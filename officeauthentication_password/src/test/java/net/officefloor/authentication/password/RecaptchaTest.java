package net.officefloor.authentication.password;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import net.officefloor.cloud.secrets.Secret;

/**
 * Tests what the {@link Recaptcha} makes of each of Google's answers.
 *
 * @author Daniel Sagenschneider
 */
public class RecaptchaTest {

	private static final String HOST = "shop.example.com";

	private final AtomicReference<String> sent = new AtomicReference<>();

	private volatile int status = 200;

	private volatile String answer;

	private HttpServer google;

	private String address;

	@BeforeEach
	public void start() throws Exception {
		this.google = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.google.createContext("/", (exchange) -> {
			this.sent.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
			byte[] bytes = this.answer.getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(this.status, bytes.length);
			exchange.getResponseBody().write(bytes);
			exchange.close();
		});
		this.google.start();
		this.address = "http://127.0.0.1:" + this.google.getAddress().getPort() + "/siteverify";
		this.at(Optional.of(HOST));
	}

	@AfterEach
	public void stop() {
		Recaptcha.setOverride(null);
		this.google.stop(0);
	}

	private void at(Optional<String> host) {
		Recaptcha.setOverride(new Recaptcha.Addresses("script", this.address, host));
	}

	private Recaptcha.Result verify(String answer) {
		this.answer = answer;
		return new Recaptcha((name) -> new Secret(name, "the " + name)).verify("a token&secret=other");
	}

	@Test
	public void passes() {
		assertEquals(Recaptcha.Result.PASSED, this.verify("{\"success\":true,\"hostname\":\"" + HOST + "\"}"));
		assertEquals("secret=the+recaptcha.secret_key&response=a+token%26secret%3Dother", this.sent.get());
	}

	@Test
	public void refusesAnotherSite() {
		assertEquals(Recaptcha.Result.REFUSED,
				this.verify("{\"success\":true,\"hostname\":\"other.example.com\"}"));
		assertEquals(Recaptcha.Result.REFUSED, this.verify("{\"success\":true}"), "Not said which site");
	}

	@Test
	public void refusesWhatGoogleRefuses() {
		assertEquals(Recaptcha.Result.REFUSED, this.verify(
				"{\"success\":false,\"hostname\":\"" + HOST + "\",\"error-codes\":[\"timeout-or-duplicate\"]}"));
	}

	/**
	 * Google lets every request through once the free checks are used.
	 */
	@Test
	public void neverPassesOverQuota() {
		assertEquals(Recaptcha.Result.UNAVAILABLE, this.verify("{\"success\":true,\"hostname\":\"" + HOST
				+ "\",\"score\":0.9,\"error-codes\":[\"Over free quota.\"]}"));
	}

	@Test
	public void neverPassesWhenGoogleCanNotSay() {
		this.status = 503;
		assertEquals(Recaptcha.Result.UNAVAILABLE, this.verify("{\"success\":true,\"hostname\":\"" + HOST + "\"}"));
		this.status = 200;
		assertEquals(Recaptcha.Result.UNAVAILABLE, this.verify("<html>"));
		this.google.stop(0);
		assertEquals(Recaptcha.Result.UNAVAILABLE, this.verify("{}"));
	}

	@Test
	public void neverPassesWhenTheApplicationsAddressIsNotKnown() {
		this.at(Optional.empty());
		assertEquals(Recaptcha.Result.UNAVAILABLE, this.verify("{\"success\":true,\"hostname\":\"\"}"));
	}

	@Test
	public void refusesNoToken() {
		Recaptcha recaptcha = new Recaptcha((name) -> new Secret(name, name));
		assertEquals(Recaptcha.Result.REFUSED, recaptcha.verify(null));
		assertEquals(Recaptcha.Result.REFUSED, recaptcha.verify(" "));
		assertEquals(Recaptcha.Result.REFUSED, recaptcha.verify("x".repeat(9000)));
	}

}

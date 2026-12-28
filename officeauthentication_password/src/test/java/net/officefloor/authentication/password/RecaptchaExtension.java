package net.officefloor.authentication.password;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Optional;

import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

import com.sun.net.httpserver.HttpServer;

import net.officefloor.cloud.awsemulator.AbstractAwsEmulatorConnectJunit;
import net.officefloor.cloud.secrets.test.SecretsExtension;
import tools.jackson.databind.ObjectMapper;

/**
 * Serves the {@link RecaptchaLocal} for tests in the one process, with made up
 * keys.
 *
 * @author Daniel Sagenschneider
 */
class RecaptchaExtension implements BeforeAllCallback, AfterAllCallback {

	/**
	 * Made up site key.
	 */
	static final String SITE_KEY = "test-site-key";

	private static final String HOST = "app.example.com";

	private final SecretsExtension secrets;

	private HttpServer server;

	RecaptchaExtension(SecretsExtension secrets) {
		this.secrets = secrets;
	}

	private String address() {
		return RecaptchaLocal.address("http://127.0.0.1:" + this.server.getAddress().getPort());
	}

	/**
	 * Obtains the address of the script.
	 */
	String getScript() {
		return this.address() + RecaptchaLocal.SCRIPT;
	}

	/**
	 * Obtains a token, as ticking the checkbox does.
	 */
	String token() {
		try {
			return new ObjectMapper().readTree(HttpClient.newHttpClient()
					.send(HttpRequest.newBuilder(URI.create(this.address() + RecaptchaLocal.TOKEN))
							.POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString())
					.body()).path("token").asString();
		} catch (Exception ex) {
			throw new IllegalStateException("No token", ex);
		}
	}

	@Override
	public void beforeAll(ExtensionContext context) throws Exception {
		if (AbstractAwsEmulatorConnectJunit.isSkipAwsEmulator()) {
			return;
		}
		this.secrets.putSecret(Recaptcha.SITE_KEY, SITE_KEY);
		this.secrets.putSecret(Recaptcha.SECRET_KEY, "test-secret-key");
		this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		this.server.createContext(RecaptchaLocal.PATH, RecaptchaLocal.handler(HOST));
		this.server.start();
		Recaptcha.setOverride(new Recaptcha.Addresses(this.getScript(), this.address() + RecaptchaLocal.VERIFY,
				Optional.of(HOST)));
	}

	@Override
	public void afterAll(ExtensionContext context) throws Exception {
		Recaptcha.setOverride(null);
		if (this.server != null) {
			this.server.stop(0);
		}
	}

}

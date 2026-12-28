package net.officefloor.authentication.password;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;

import net.officefloor.cloud.cloudformation.FrontDoor;
import net.officefloor.cloud.secrets.Secrets;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * <p>
 * Checks with Google's reCAPTCHA that a person, not a script, is asking for an
 * email, such as to sign up or to reset a forgotten password. So nobody who is
 * not signed in can have an email sent without it.
 * <p>
 * The page shows the checkbox with the {@link #getSiteKey()} and sends the
 * token it gives with the request. Google accepts each token once, for two
 * minutes. As the application's address is not known before it is first live,
 * its key is made without Google checking the domain, so the answer's host is
 * checked here to be the application's own, as Google asks.
 * <p>
 * Run locally, {@link RecaptchaLocal} stands in for Google.
 *
 * @author Daniel Sagenschneider
 */
class Recaptcha {

	/**
	 * Name of the secret holding the site key. It is no secret, being on the
	 * page, yet is kept with the other so the person gives both the one way.
	 */
	static final String SITE_KEY = "recaptcha.site_key";

	/**
	 * Name of the secret holding the secret key.
	 */
	static final String SECRET_KEY = "recaptcha.secret_key";

	/**
	 * Environment variable giving the address of the {@link RecaptchaLocal},
	 * only when run locally.
	 */
	static final String LOCAL_VARIABLE = "OFFICEAUTHENTICATION_LOCAL_RECAPTCHA";

	/**
	 * Script of the checkbox.
	 */
	static final String GOOGLE_SCRIPT = "https://www.google.com/recaptcha/api.js";

	/**
	 * Where Google checks a token.
	 */
	static final String GOOGLE_VERIFY = "https://www.google.com/recaptcha/api/siteverify";

	/**
	 * Google's message once the free checks of the month are used, when it lets
	 * every request through.
	 */
	private static final String OVER_QUOTA = "over free quota";

	/**
	 * Longest token accepted.
	 */
	private static final int MAX_TOKEN_LENGTH = 8192;

	/**
	 * Where the script and the check are, and the host the check must be of.
	 *
	 * @param script Address of the script.
	 * @param verify Address checking a token.
	 * @param host   Host of the application, or empty when not known.
	 */
	static record Addresses(String script, String verify, Optional<String> host) {
	}

	/**
	 * Result of a check.
	 */
	static enum Result {

		/**
		 * A person made the request.
		 */
		PASSED,

		/**
		 * Not checked to be a person.
		 */
		REFUSED,

		/**
		 * Google could not be asked, so nothing is known.
		 */
		UNAVAILABLE
	}

	private static final ObjectMapper mapper = new ObjectMapper();

	/**
	 * {@link Addresses} for testing in the one process.
	 */
	private static volatile Addresses override = null;

	/**
	 * {@link HttpClient} kept between requests.
	 */
	private static final class Client {
		private static final HttpClient INSTANCE = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
				.followRedirects(HttpClient.Redirect.NEVER).build();
	}

	/**
	 * Overrides the {@link Addresses}, for testing.
	 *
	 * @param addresses {@link Addresses}, or <code>null</code> for the usual.
	 */
	static void setOverride(Addresses addresses) {
		override = addresses;
	}

	private static Addresses addresses() {
		Addresses overridden = override;
		if (overridden != null) {
			return overridden;
		}
		Optional<String> host = FrontDoor.runningOrigin().map((origin) -> URI.create(origin).getHost());
		String local = System.getenv(LOCAL_VARIABLE);
		return ((local != null) && !local.isBlank())
				? new Addresses(local + RecaptchaLocal.SCRIPT, local + RecaptchaLocal.VERIFY, host)
				: new Addresses(GOOGLE_SCRIPT, GOOGLE_VERIFY, host);
	}

	private final Secrets secrets;

	/**
	 * Instantiate.
	 *
	 * @param secrets {@link Secrets} holding the keys.
	 */
	Recaptcha(Secrets secrets) {
		this.secrets = secrets;
	}

	/**
	 * Obtains the site key, for the page.
	 *
	 * @return Site key.
	 */
	String getSiteKey() {
		return this.secrets.getSecret(SITE_KEY).reveal();
	}

	/**
	 * Obtains the address of the script, for the page.
	 *
	 * @return Address of the script.
	 */
	String getScript() {
		return addresses().script();
	}

	/**
	 * Checks the token the page sent. Refused unless Google says it is good, and
	 * of this application's own page.
	 *
	 * @param token Token from the page. May be <code>null</code>.
	 * @return {@link Result}.
	 */
	Result verify(String token) {
		if ((token == null) || token.isBlank() || (token.length() > MAX_TOKEN_LENGTH)) {
			return Result.REFUSED;
		}
		Addresses addresses = addresses();
		if (addresses.host().isEmpty()) {
			return Result.UNAVAILABLE; // can not be checked to be of this application
		}

		// Nothing of the person is sent, not even their address
		String form = "secret=" + encode(this.secrets.getSecret(SECRET_KEY).reveal()) + "&response=" + encode(token);
		HttpRequest request = HttpRequest.newBuilder(URI.create(addresses.verify())).timeout(Duration.ofSeconds(10))
				.header("Content-Type", "application/x-www-form-urlencoded")
				.POST(HttpRequest.BodyPublishers.ofString(form)).build();
		String answered;
		try {
			HttpResponse<String> response = Client.INSTANCE.send(request, HttpResponse.BodyHandlers.ofString());
			if (response.statusCode() != 200) {
				return Result.UNAVAILABLE;
			}
			answered = response.body();
		} catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			return Result.UNAVAILABLE;
		} catch (java.io.IOException ex) {
			return Result.UNAVAILABLE;
		}
		JsonNode answer;
		try {
			answer = mapper.readTree(answered);
		} catch (RuntimeException ex) {
			return Result.UNAVAILABLE;
		}

		// Past the free checks Google says yes to all, so its yes means nothing
		if (answered.toLowerCase(java.util.Locale.ROOT).contains(OVER_QUOTA)) {
			return Result.UNAVAILABLE;
		}
		boolean isPassed = answer.path("success").asBoolean(false)
				&& addresses.host().get().equalsIgnoreCase(answer.path("hostname").asString(""));
		return isPassed ? Result.PASSED : Result.REFUSED;
	}

	private static String encode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

}

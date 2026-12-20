package net.officefloor.authentication.password;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import net.officefloor.cloud.cognito.CognitoLogin;
import net.officefloor.cloud.cognito.CognitoSessions;
import net.officefloor.cloud.cognito.CognitoUserPoolSettings;
import net.officefloor.cloud.cognito.LoginFailedException;
import net.officefloor.cloud.cognito.LoginTokens;
import tools.jackson.databind.JsonNode;

/**
 * Sessions started by signing in with a user name and password, through
 * {@link CognitoSessions}: the further step of an authenticator app code or a
 * first new password, held encrypted in a cookie while it waits, changing the
 * password, and the person's authenticator app.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordSessions {

	/**
	 * Obtains the {@link PasswordSessions} of the {@link CognitoSessions}.
	 *
	 * @param sessions {@link CognitoSessions}.
	 * @return {@link PasswordSessions}.
	 */
	public static PasswordSessions of(CognitoSessions sessions) {
		return new PasswordSessions(sessions);
	}

	/**
	 * {@link CognitoSessions}.
	 */
	private final CognitoSessions sessions;

	/**
	 * {@link PasswordLogin}.
	 */
	private final PasswordLogin login;

	/**
	 * Instantiate.
	 *
	 * @param sessions {@link CognitoSessions}.
	 */
	private PasswordSessions(CognitoSessions sessions) {
		this.sessions = sessions;
		this.login = PasswordLogin.of(sessions.getLogin());
	}

	/**
	 * Name of the cookie holding a sign in waiting for a further step: the
	 * authenticator code, or a new password after an invitation.
	 * <code>SameSite=Strict</code>, as the step is answered on this site.
	 */
	public static final String CHALLENGE_COOKIE = "__Host-officecloud_challenge";

	/**
	 * Time allowed to answer the further step, which is as long as Cognito keeps
	 * the sign in open.
	 */
	public static final Duration CHALLENGE_DURATION = Duration
			.ofMinutes(CognitoUserPoolSettings.AUTH_SESSION_MINUTES);

	/**
	 * Binds the encrypted waiting sign in to its purpose.
	 */
	private static final String CHALLENGE_BINDING = "officecloud.challenge";

	/**
	 * Result of a step of signing in with a user name and password.
	 */
	public static class Started {

		private final CognitoSessions.NewSession session;

		private final PasswordLogin.Challenge challenge;

		private final String challengeCookie;

		private Started(CognitoSessions.NewSession session, PasswordLogin.Challenge challenge, String challengeCookie) {
			this.session = session;
			this.challenge = challenge;
			this.challengeCookie = challengeCookie;
		}

		/**
		 * Indicates if an authenticator code is needed to finish signing in.
		 *
		 * @return <code>true</code> if an authenticator code is needed.
		 */
		public boolean isMfaRequired() {
			return this.challenge == PasswordLogin.Challenge.MFA;
		}

		/**
		 * Obtains the further step needed.
		 *
		 * @return {@link PasswordLogin.Challenge}, or <code>null</code> if signed in.
		 */
		public PasswordLogin.Challenge getChallenge() {
			return this.challenge;
		}

		/**
		 * Obtains the session, when signed in.
		 *
		 * @return {@link CognitoSessions.NewSession}, or <code>null</code> if a further step is
		 *         needed.
		 */
		public CognitoSessions.NewSession getSession() {
			return this.session;
		}

		/**
		 * Obtains the value of the {@link CognitoSessions#CHALLENGE_COOKIE}, when a
		 * further step is needed.
		 *
		 * @return Value of the cookie, or <code>null</code> if signed in.
		 */
		public String getChallengeCookie() {
			return this.challengeCookie;
		}

		@Override
		public String toString() {
			return "Started[" + (this.challenge == null ? "signed in" : this.challenge) + ", ****]";
		}
	}

	/**
	 * Details to set up an authenticator app.
	 */
	public static class MfaSetup {

		private final String secret;

		private final String uri;

		private MfaSetup(String secret, String uri) {
			this.secret = secret;
			this.uri = uri;
		}

		/**
		 * Obtains the secret, in base32, for typing into an authenticator app.
		 *
		 * @return Secret.
		 */
		public String getSecret() {
			return this.secret;
		}

		/**
		 * Obtains the <code>otpauth://</code> address, for showing as a QR code.
		 *
		 * @return Address for the authenticator app.
		 */
		public String getUri() {
			return this.uri;
		}

		@Override
		public String toString() {
			return "MfaSetup[****]";
		}
	}

	/**
	 * Starts signing in with a user name and password. A further step may be
	 * needed: {@link #completeMfa(String, String)} or
	 * {@link #completeNewPassword(String, String)}.
	 *
	 * @param username User name, or verified email.
	 * @param password Password.
	 * @return {@link Started}.
	 * @throws LoginFailedException If fails to sign in.
	 */
	public Started begin(String username, String password) throws LoginFailedException {
		return this.toStarted(this.login.signIn(username, password));
	}

	/**
	 * Starts a session, or holds the waiting sign in in the browser.
	 */
	private Started toStarted(PasswordLogin.LoginStep step) throws LoginFailedException {
		if (step.getChallenge() == null) {
			return new Started(this.sessions.startSession(step.getTokens()), null, null);
		}
		Map<String, Object> pending = new LinkedHashMap<>();
		pending.put("challenge", step.getChallenge().name());
		pending.put("username", step.getUsername());
		pending.put("session", step.getChallengeSession());
		return new Started(null, step.getChallenge(), this.sessions.seal(CHALLENGE_BINDING, pending, CHALLENGE_DURATION));
	}

	/**
	 * Opens the waiting sign in for a further step.
	 */
	private JsonNode openChallenge(String challengeCookie, PasswordLogin.Challenge challenge)
			throws LoginFailedException {
		Optional<JsonNode> pending = this.sessions.unseal(CHALLENGE_BINDING, challengeCookie);
		if (pending.isEmpty() || !challenge.name().equals(pending.get().path("challenge").asString(""))) {
			throw new LoginFailedException(CognitoLogin.SIGN_IN_EXPIRED, null);
		}
		return pending.get();
	}

	/**
	 * Finishes signing in with the code from the user's authenticator app.
	 *
	 * @param challengeCookie Value of the {@link #CHALLENGE_COOKIE}.
	 * @param code            Code from the authenticator app.
	 * @return {@link CognitoSessions.NewSession}.
	 * @throws MfaCodeException     If the code is wrong. The user may try again.
	 * @throws LoginFailedException If the sign in has expired.
	 */
	public CognitoSessions.NewSession completeMfa(String challengeCookie, String code) throws LoginFailedException {
		JsonNode pending = this.openChallenge(challengeCookie, PasswordLogin.Challenge.MFA);
		if ((code == null) || (!code.matches("[0-9]{6}"))) {
			throw new MfaCodeException(null);
		}
		return this.sessions.startSession(this.login.respondToMfa(pending.path("username").asString(""),
				pending.path("session").asString(""), code));
	}

	/**
	 * Sets the user's own password, on first signing in after an invitation.
	 *
	 * @param challengeCookie Value of the {@link #CHALLENGE_COOKIE}.
	 * @param newPassword     New password.
	 * @return {@link Started}, which may still ask for an authenticator code.
	 * @throws PasswordException    If the password is not acceptable. The user
	 *                              may try again.
	 * @throws LoginFailedException If the sign in has expired.
	 */
	public Started completeNewPassword(String challengeCookie, String newPassword) throws LoginFailedException {
		JsonNode pending = this.openChallenge(challengeCookie, PasswordLogin.Challenge.NEW_PASSWORD);
		if ((newPassword == null) || newPassword.isBlank()) {
			throw new PasswordException(null);
		}
		return this.toStarted(this.login.respondToNewPassword(pending.path("username").asString(""),
				pending.path("session").asString(""), newPassword));
	}

	/**
	 * Changes the signed in user's password.
	 *
	 * @param sessionToken     Session token.
	 * @param previousPassword Current password.
	 * @param newPassword      New password.
	 * @throws LoginFailedException If not signed in, the current password is
	 *                              wrong, or the new one is not acceptable.
	 */
	public void changePassword(String sessionToken, String previousPassword, String newPassword)
			throws LoginFailedException {
		this.login.changePassword(this.sessions.getAccessToken(sessionToken), previousPassword, newPassword);
	}

	/**
	 * Indicates whether the signed in user is asked for an authenticator code at
	 * sign in.
	 *
	 * @param sessionToken Session token.
	 * @return <code>true</code> if asked for an authenticator code.
	 * @throws LoginFailedException If not signed in.
	 */
	public boolean isMfaEnabled(String sessionToken) throws LoginFailedException {
		return this.login.isSoftwareTokenEnabled(this.sessions.getAccessToken(sessionToken));
	}

	/**
	 * Starts setting up an authenticator app for the signed in user.
	 *
	 * @param sessionToken Session token.
	 * @return {@link MfaSetup}, with the secret for the authenticator app.
	 * @throws LoginFailedException If not signed in.
	 */
	public MfaSetup setUpMfa(String sessionToken) throws LoginFailedException {
		String accessToken = this.sessions.getAccessToken(sessionToken);
		String username = CognitoSessions.readClaims(accessToken).getUsername();
		String secret = this.login.associateSoftwareToken(accessToken);
		String issuer = this.login.getMfaIssuer();
		String uri = "otpauth://totp/" + uriEncode(issuer) + ":" + uriEncode(username) + "?secret=" + secret
				+ "&issuer=" + uriEncode(issuer) + "&algorithm=SHA1&digits=6&period=30";
		return new MfaSetup(secret, uri);
	}

	/**
	 * Finishes setting up an authenticator app, with a code it shows. From then
	 * on its code is asked for at sign in.
	 *
	 * @param sessionToken Session token.
	 * @param code         Code from the authenticator app.
	 * @throws MfaCodeException     If the code is wrong.
	 * @throws LoginFailedException If not signed in.
	 */
	public void confirmMfa(String sessionToken, String code) throws LoginFailedException {
		if ((code == null) || (!code.matches("[0-9]{6}"))) {
			throw new MfaCodeException(null);
		}
		this.login.verifySoftwareToken(this.sessions.getAccessToken(sessionToken), code);
	}

	/**
	 * Stops asking the signed in user for an authenticator code. Needs the
	 * password and a current code, so a session alone, such as one left open on
	 * a shared computer, cannot turn it off.
	 *
	 * @param sessionToken Session token.
	 * @param password     User's password.
	 * @param code         Code from the authenticator app.
	 * @throws MfaCodeException     If the code is wrong.
	 * @throws LoginFailedException If not signed in, or the password is wrong.
	 */
	public void disableMfa(String sessionToken, String password, String code) throws LoginFailedException {
		String username = CognitoSessions.readClaims(this.sessions.getAccessToken(sessionToken)).getUsername();

		// Check the password and code by signing in again
		PasswordLogin.LoginStep step = this.login.signIn(username, password);
		LoginTokens tokens;
		if (step.getChallenge() == PasswordLogin.Challenge.NEW_PASSWORD) {
			throw new LoginFailedException("Incorrect password", null);
		} else if (step.isMfaRequired()) {
			if ((code == null) || (!code.matches("[0-9]{6}"))) {
				throw new MfaCodeException(null);
			}
			tokens = this.login.respondToMfa(step.getUsername(), step.getChallengeSession(), code);
		} else {
			tokens = step.getTokens(); // already off
		}

		// Turn off, then discard the tokens of the check
		try {
			this.login.disableSoftwareToken(tokens.getAccessToken());
		} finally {
			this.sessions.getLogin().revoke(tokens.getRefreshToken());
		}
	}

	/**
	 * Encodes a part of the authenticator address.
	 *
	 * @param value Value.
	 * @return Encoded value.
	 */
	private static String uriEncode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
	}

	/**
	 * Signs in and starts a session.
	 *
	 * @param username User name.
	 * @param password Password.
	 * @return {@link CognitoSessions.NewSession}.
	 * @throws LoginFailedException If fails to sign in.
	 */
	public CognitoSessions.NewSession start(String username, String password) throws LoginFailedException {
		return this.sessions.startSession(this.login.login(username, password));
	}


}

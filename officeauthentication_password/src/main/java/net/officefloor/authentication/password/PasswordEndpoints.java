package net.officefloor.authentication.password;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import net.officefloor.cloud.cognito.CognitoLogin;
import net.officefloor.cloud.cognito.CognitoSessions;
import net.officefloor.cloud.cognito.CrossSiteCheck;
import net.officefloor.cloud.cognito.LoginFailedException;
import net.officefloor.cloud.cognito.NotPermittedException;
import net.officefloor.cloud.cognito.SignInHttp;
import net.officefloor.cloud.secrets.Secrets;
import net.officefloor.server.http.HttpRequest;
import net.officefloor.server.http.HttpRequestCookie;
import net.officefloor.server.http.HttpResponse;
import net.officefloor.server.http.HttpStatus;
import net.officefloor.server.http.ServerHttpConnection;
import net.officefloor.web.security.HttpAccess;
import net.officefloor.web.security.HttpAccessControl;
import tools.jackson.databind.JsonNode;

/**
 * Endpoints of signing in with a user name and password: signing in, with its
 * authenticator app code or first new password, signing up, a forgotten or
 * changed password, inviting a person, and the person's authenticator app.
 * Added under the base path by {@link PasswordSignIn}.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordEndpoints {


	/**
	 * Message when the CAPTCHA is not solved.
	 */
	public static final String CAPTCHA_FAILED = "Please complete the check that you are a person";

	/**
	 * Message when the CAPTCHA can not be checked.
	 */
	public static final String CAPTCHA_UNAVAILABLE = "The check that you are a person is not working just now. Please try again later";

	/**
	 * <code>POST login</code>: signs in with <code>{"username", "password"}</code>
	 * and starts a session.
	 *
	 * @param connection     {@link ServerHttpConnection}.
	 * @param sessions       {@link CognitoSessions}.
	 * @param crossSiteCheck {@link CrossSiteCheck}.
	 * @throws IOException If fails to write the response.
	 */
	public void login(ServerHttpConnection connection, CognitoSessions sessions, CrossSiteCheck crossSiteCheck)
			throws IOException {
		HttpRequest request = connection.getRequest();

		// Refuse sign in from other sites
		if (crossSiteCheck.isCrossSiteChange(request)) {
			SignInHttp.sendError(connection, HttpStatus.FORBIDDEN, "Sign in from another site is not allowed");
			return;
		}

		// Read the credentials
		JsonNode body = SignInHttp.readJson(request);
		String username = body.path("username").asString(null);
		String password = body.path("password").asString(null);
		if (SignInHttp.isBlank(username) || SignInHttp.isBlank(password)) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, "Provide username and password");
			return;
		}

		// Sign in
		PasswordSessions.Started started;
		try {
			started = PasswordSessions.of(sessions).begin(username, password);
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage());
			return;
		}

		started(connection, sessions, started);
	}

	/**
	 * Answers a step of signing in: signed in, or <code>202</code> with the
	 * further step, <code>{"challenge": "MFA"}</code> for
	 * <code>POST login/mfa</code> or <code>{"challenge": "NEW_PASSWORD"}</code>
	 * for <code>POST login/password</code>.
	 */
	private static void started(ServerHttpConnection connection, CognitoSessions sessions,
			PasswordSessions.Started started) throws IOException {
		if (started.getChallenge() != null) {
			setChallengeCookie(connection.getResponse(), started.getChallengeCookie(),
					PasswordSessions.CHALLENGE_DURATION.getSeconds());
			SignInHttp.sendJson(connection, HttpStatus.ACCEPTED, Map.of("challenge", started.getChallenge().name()));
			return;
		}
		setChallengeCookie(connection.getResponse(), "", 0);
		SignInHttp.signedIn(connection, sessions, started.getSession());
	}

	/**
	 * <code>POST login/mfa</code>: finishes signing in with
	 * <code>{"code"}</code> from the user's authenticator app, after
	 * <code>POST login</code> answered <code>202</code>. A wrong code may be
	 * tried again while the sign in lasts.
	 *
	 * @param connection     {@link ServerHttpConnection}.
	 * @param sessions       {@link CognitoSessions}.
	 * @param crossSiteCheck {@link CrossSiteCheck}.
	 * @throws IOException If fails to write the response.
	 */
	public void loginMfa(ServerHttpConnection connection, CognitoSessions sessions, CrossSiteCheck crossSiteCheck)
			throws IOException {
		HttpRequest request = connection.getRequest();
		if (crossSiteCheck.isCrossSiteChange(request)) {
			SignInHttp.sendError(connection, HttpStatus.FORBIDDEN, "Sign in from another site is not allowed");
			return;
		}
		String code = SignInHttp.readJson(request).path("code").asString(null);
		CognitoSessions.NewSession session;
		try {
			session = PasswordSessions.of(sessions).completeMfa(challengeCookie(request), code);
		} catch (MfaCodeException ex) {
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage()); // may try again
			return;
		} catch (LoginFailedException ex) {
			setChallengeCookie(connection.getResponse(), "", 0);
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage());
			return;
		}
		setChallengeCookie(connection.getResponse(), "", 0);
		SignInHttp.signedIn(connection, sessions, session);
	}

	/**
	 * <code>POST login/password</code>: sets the user's own password with
	 * <code>{"password"}</code>, on first signing in after an invitation, after
	 * <code>POST login</code> answered <code>202</code>
	 * <code>{"challenge": "NEW_PASSWORD"}</code>. A password that is not
	 * acceptable answers <code>400</code> and may be tried again.
	 *
	 * @param connection     {@link ServerHttpConnection}.
	 * @param sessions       {@link CognitoSessions}.
	 * @param crossSiteCheck {@link CrossSiteCheck}.
	 * @throws IOException If fails to write the response.
	 */
	public void loginPassword(ServerHttpConnection connection, CognitoSessions sessions,
			CrossSiteCheck crossSiteCheck) throws IOException {
		HttpRequest request = connection.getRequest();
		if (crossSiteCheck.isCrossSiteChange(request)) {
			SignInHttp.sendError(connection, HttpStatus.FORBIDDEN, "Sign in from another site is not allowed");
			return;
		}
		String password = SignInHttp.readJson(request).path("password").asString(null);
		PasswordSessions.Started started;
		try {
			started = PasswordSessions.of(sessions).completeNewPassword(challengeCookie(request), password);
		} catch (PasswordException ex) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, ex.getMessage()); // may try again
			return;
		} catch (LoginFailedException ex) {
			setChallengeCookie(connection.getResponse(), "", 0);
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage());
			return;
		}
		started(connection, sessions, started);
	}

	/**
	 * <code>POST signup</code>: signs a new user up with
	 * <code>{"username", "password", "email", "captcha"}</code>, where
	 * <code>captcha</code> is the token reCAPTCHA gave the page. Cognito emails a code to confirm the email. Answers <code>202</code> with
	 * <code>{"codeSentTo"}</code>, the masked email. Only when sign up is turned
	 * on, otherwise <code>404</code>.
	 *
	 * @param connection     {@link ServerHttpConnection}.
	 * @param login          {@link CognitoLogin}.
	 * @param crossSiteCheck {@link CrossSiteCheck}.
	 * @param secrets        {@link Secrets} holding reCAPTCHA's keys.
	 * @throws IOException If fails to write the response.
	 */
	public void signUp(ServerHttpConnection connection, CognitoLogin login, CrossSiteCheck crossSiteCheck,
			Secrets secrets) throws IOException {
		if (!checkSignUp(connection, login, crossSiteCheck)) {
			return;
		}
		JsonNode body = SignInHttp.readJson(connection.getRequest());

		// A person, not a script, must be signing up
		if (!checkPerson(connection, body, secrets)) {
			return;
		}

		String username = body.path("username").asString(null);
		String password = body.path("password").asString(null);
		String email = body.path("email").asString(null);
		if (SignInHttp.isBlank(username) || SignInHttp.isBlank(password) || SignInHttp.isBlank(email)) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, "Provide username, password and email");
			return;
		}
		String codeSentTo;
		try {
			codeSentTo = PasswordLogin.of(login).signUp(username, password, email);
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, ex.getMessage());
			return;
		}
		Map<String, Object> answer = new LinkedHashMap<>();
		answer.put("codeSentTo", codeSentTo);
		SignInHttp.sendJson(connection, HttpStatus.ACCEPTED, answer);
	}

	/**
	 * <code>POST signup/confirm</code>: confirms a sign up with
	 * <code>{"username", "code"}</code>, the code emailed. Answers
	 * <code>204</code>, then the user signs in, <code>400</code> if the code is
	 * wrong, or <code>409</code> if the email already has an account.
	 *
	 * @param connection     {@link ServerHttpConnection}.
	 * @param login          {@link CognitoLogin}.
	 * @param crossSiteCheck {@link CrossSiteCheck}.
	 * @throws IOException If fails to write the response.
	 */
	public void signUpConfirm(ServerHttpConnection connection, CognitoLogin login, CrossSiteCheck crossSiteCheck)
			throws IOException {
		if (!checkSignUp(connection, login, crossSiteCheck)) {
			return;
		}
		JsonNode body = SignInHttp.readJson(connection.getRequest());
		String username = body.path("username").asString(null);
		String code = body.path("code").asString(null);
		if (SignInHttp.isBlank(username) || SignInHttp.isBlank(code)) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, "Provide username and code");
			return;
		}
		try {
			PasswordLogin.of(login).confirmSignUp(username, code);
		} catch (EmailTakenException ex) {
			SignInHttp.sendError(connection, HttpStatus.CONFLICT, ex.getMessage());
			return;
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, ex.getMessage());
			return;
		}
		SignInHttp.sendNoContent(connection);
	}

	/**
	 * <code>POST signup/resend</code>: emails a new sign up code, for
	 * <code>{"username", "captcha"}</code>, <code>captcha</code> being the token
	 * reCAPTCHA gave the page. Always answers <code>202</code> once checked.
	 *
	 * @param connection     {@link ServerHttpConnection}.
	 * @param login          {@link CognitoLogin}.
	 * @param crossSiteCheck {@link CrossSiteCheck}.
	 * @param secrets        {@link Secrets} holding reCAPTCHA's keys.
	 * @throws IOException If fails to write the response.
	 */
	public void signUpResend(ServerHttpConnection connection, CognitoLogin login, CrossSiteCheck crossSiteCheck,
			Secrets secrets) throws IOException {
		if (!checkSignUp(connection, login, crossSiteCheck)) {
			return;
		}
		JsonNode body = SignInHttp.readJson(connection.getRequest());
		if (!checkPerson(connection, body, secrets)) {
			return;
		}
		String username = body.path("username").asString(null);
		if (!SignInHttp.isBlank(username)) {
			PasswordLogin.of(login).resendSignUpCode(username);
		}
		SignInHttp.sendAccepted(connection);
	}

	/**
	 * <code>POST password/forgot</code>: emails a code to reset the password,
	 * for <code>{"username", "captcha"}</code>, a user name or verified email, and
	 * the token reCAPTCHA gave the page. Always answers <code>202</code> once
	 * checked, so it does not reveal who has an account.
	 *
	 * @param connection     {@link ServerHttpConnection}.
	 * @param login          {@link CognitoLogin}.
	 * @param crossSiteCheck {@link CrossSiteCheck}.
	 * @param secrets        {@link Secrets} holding reCAPTCHA's keys.
	 * @throws IOException If fails to write the response.
	 */
	public void passwordForgot(ServerHttpConnection connection, CognitoLogin login, CrossSiteCheck crossSiteCheck,
			Secrets secrets) throws IOException {
		if (crossSiteCheck.isCrossSiteChange(connection.getRequest())) {
			SignInHttp.sendError(connection, HttpStatus.FORBIDDEN, "Not allowed from another site");
			return;
		}
		JsonNode body = SignInHttp.readJson(connection.getRequest());
		if (!checkPerson(connection, body, secrets)) {
			return;
		}
		String username = body.path("username").asString(null);
		if (!SignInHttp.isBlank(username)) {
			PasswordLogin.of(login).forgotPassword(username);
		}
		SignInHttp.sendAccepted(connection);
	}

	/**
	 * <code>POST password/reset</code>: sets a new password with
	 * <code>{"username", "code", "password"}</code>, the code emailed by
	 * <code>POST password/forgot</code>. Answers <code>204</code>, or
	 * <code>400</code>.
	 *
	 * @param connection     {@link ServerHttpConnection}.
	 * @param login          {@link CognitoLogin}.
	 * @param crossSiteCheck {@link CrossSiteCheck}.
	 * @throws IOException If fails to write the response.
	 */
	public void passwordReset(ServerHttpConnection connection, CognitoLogin login, CrossSiteCheck crossSiteCheck)
			throws IOException {
		if (crossSiteCheck.isCrossSiteChange(connection.getRequest())) {
			SignInHttp.sendError(connection, HttpStatus.FORBIDDEN, "Not allowed from another site");
			return;
		}
		JsonNode body = SignInHttp.readJson(connection.getRequest());
		String username = body.path("username").asString(null);
		String code = body.path("code").asString(null);
		String password = body.path("password").asString(null);
		if (SignInHttp.isBlank(username) || SignInHttp.isBlank(code) || SignInHttp.isBlank(password)) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, "Provide username, code and password");
			return;
		}
		try {
			PasswordLogin.of(login).confirmForgotPassword(username, code, password);
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, ex.getMessage());
			return;
		}
		SignInHttp.sendNoContent(connection);
	}

	/**
	 * <code>POST password/change</code>: changes the signed in user's password
	 * with <code>{"password", "newPassword"}</code>. Answers <code>204</code>,
	 * <code>400</code> for a new password that is not acceptable, or
	 * <code>401</code> for a wrong current password.
	 *
	 * @param connection {@link ServerHttpConnection}.
	 * @param sessions   {@link CognitoSessions}.
	 * @throws IOException If fails to write the response.
	 */
	@HttpAccess
	public void passwordChange(ServerHttpConnection connection, CognitoSessions sessions) throws IOException {
		JsonNode body = SignInHttp.readJson(connection.getRequest());
		String password = body.path("password").asString(null);
		String newPassword = body.path("newPassword").asString(null);
		if (SignInHttp.isBlank(password) || SignInHttp.isBlank(newPassword)) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, "Provide password and newPassword");
			return;
		}
		try {
			PasswordSessions.of(sessions).changePassword(SignInHttp.sessionToken(connection), password, newPassword);
		} catch (PasswordException ex) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, ex.getMessage());
			return;
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage());
			return;
		}
		SignInHttp.sendNoContent(connection);
	}

	/**
	 * <code>GET captcha</code>: what the page needs to show reCAPTCHA's checkbox
	 * before an email is sent, as <code>{"siteKey", "script"}</code>.
	 *
	 * @param connection {@link ServerHttpConnection}.
	 * @param secrets    {@link Secrets} holding the site key.
	 * @throws IOException If fails to write the response.
	 */
	public void captcha(ServerHttpConnection connection, Secrets secrets) throws IOException {
		Recaptcha recaptcha = new Recaptcha(secrets);
		Map<String, Object> answer = new LinkedHashMap<>();
		answer.put("siteKey", recaptcha.getSiteKey());
		answer.put("script", recaptcha.getScript());
		SignInHttp.sendJson(connection, HttpStatus.OK, answer);
	}

	/**
	 * Checks a person, not a script, makes the request, before anything that
	 * sends an email to someone not signed in.
	 *
	 * @param connection {@link ServerHttpConnection}, answered if refused.
	 * @param body       Body of the request, with its <code>captcha</code>.
	 * @param secrets    {@link Secrets} holding the keys.
	 * @return <code>true</code> to carry on.
	 * @throws IOException If fails to write the response.
	 */
	private static boolean checkPerson(ServerHttpConnection connection, JsonNode body, Secrets secrets)
			throws IOException {
		switch (new Recaptcha(secrets).verify(body.path("captcha").asString(null))) {
		case PASSED:
			return true;
		case UNAVAILABLE:
			SignInHttp.sendError(connection, HttpStatus.SERVICE_UNAVAILABLE, CAPTCHA_UNAVAILABLE);
			return false;
		default:
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, CAPTCHA_FAILED);
			return false;
		}
	}

	/**
	 * <code>POST users</code>: invites a user, with
	 * <code>{"username", "email"}</code>. The signed in user must have the
	 * administrator role, <code>admin</code> unless configured otherwise.
	 * Cognito emails the new user a temporary password. Answers
	 * <code>201</code>, <code>400</code> if refused, <code>401</code> if not
	 * signed in, or <code>403</code> without the role.
	 *
	 * @param caller         {@link HttpAccessControl} of the signed in user.
	 * @param connection     {@link ServerHttpConnection}.
	 * @param login          {@link CognitoLogin}.
	 * @throws IOException If fails to write the response.
	 */
	public void inviteUser(HttpAccessControl caller, ServerHttpConnection connection, CognitoLogin login)
			throws IOException {
		JsonNode body = SignInHttp.readJson(connection.getRequest());
		String username = body.path("username").asString(null);
		String email = body.path("email").asString(null);
		try {
			if (!caller.inRole(login.getAdminRole())) {
				throw new NotPermittedException(login.getAdminRole());
			}
			if (SignInHttp.isBlank(username) || SignInHttp.isBlank(email)) {
				SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, "Provide username and email");
				return;
			}
			PasswordLogin.of(login).invite(caller, username, email);
		} catch (NotPermittedException ex) {
			SignInHttp.sendError(connection, HttpStatus.FORBIDDEN, "Not permitted");
			return;
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, ex.getMessage());
			return;
		}
		connection.getResponse().getHeaders().addHeader("Cache-Control", "no-store");
		connection.getResponse().setStatus(HttpStatus.CREATED);
	}

	/**
	 * Checks a sign up request may go ahead.
	 */
	private static boolean checkSignUp(ServerHttpConnection connection, CognitoLogin login,
			CrossSiteCheck crossSiteCheck) throws IOException {
		if (!PasswordLogin.of(login).isSignUpEnabled()) {
			SignInHttp.sendError(connection, HttpStatus.NOT_FOUND, "Sign up is not available");
			return false;
		}
		if (crossSiteCheck.isCrossSiteChange(connection.getRequest())) {
			SignInHttp.sendError(connection, HttpStatus.FORBIDDEN, "Not allowed from another site");
			return false;
		}
		return true;
	}

	/**
	 * Obtains the value of the waiting sign in cookie.
	 */
	private static String challengeCookie(HttpRequest request) {
		HttpRequestCookie cookie = request.getCookies().getCookie(PasswordSessions.CHALLENGE_COOKIE);
		return (cookie == null) ? null : cookie.getValue();
	}

	/**
	 * <code>GET mfa</code>: whether the signed in user is asked for an
	 * authenticator code, as <code>{"enabled"}</code>.
	 *
	 * @param connection {@link ServerHttpConnection}.
	 * @param sessions   {@link CognitoSessions}.
	 * @throws IOException If fails to write the response.
	 */
	@HttpAccess
	public void mfa(ServerHttpConnection connection, CognitoSessions sessions) throws IOException {
		try {
			boolean isEnabled = PasswordSessions.of(sessions).isMfaEnabled(SignInHttp.sessionToken(connection));
			SignInHttp.sendJson(connection, HttpStatus.OK, Map.of("enabled", isEnabled));
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage());
		}
	}

	/**
	 * <code>POST mfa/setup</code>: starts setting up an authenticator app.
	 * Answers <code>{"secret", "uri"}</code>: the secret to type in, and the
	 * <code>otpauth://</code> address to show as a QR code. Finish with
	 * <code>POST mfa/confirm</code>.
	 *
	 * @param connection {@link ServerHttpConnection}.
	 * @param sessions   {@link CognitoSessions}.
	 * @throws IOException If fails to write the response.
	 */
	@HttpAccess
	public void mfaSetup(ServerHttpConnection connection, CognitoSessions sessions) throws IOException {
		try {
			PasswordSessions.MfaSetup setup = PasswordSessions.of(sessions).setUpMfa(SignInHttp.sessionToken(connection));
			Map<String, Object> body = new LinkedHashMap<>();
			body.put("secret", setup.getSecret());
			body.put("uri", setup.getUri());
			SignInHttp.sendJson(connection, HttpStatus.OK, body);
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage());
		}
	}

	/**
	 * <code>POST mfa/confirm</code>: finishes setting up an authenticator app
	 * with <code>{"code"}</code> it shows. From then on its code is asked for at
	 * sign in. Answers <code>204</code>, or <code>400</code> for a wrong code.
	 *
	 * @param connection {@link ServerHttpConnection}.
	 * @param sessions   {@link CognitoSessions}.
	 * @throws IOException If fails to write the response.
	 */
	@HttpAccess
	public void mfaConfirm(ServerHttpConnection connection, CognitoSessions sessions) throws IOException {
		String code = SignInHttp.readJson(connection.getRequest()).path("code").asString(null);
		try {
			PasswordSessions.of(sessions).confirmMfa(SignInHttp.sessionToken(connection), code);
		} catch (MfaCodeException ex) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, ex.getMessage());
			return;
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage());
			return;
		}
		SignInHttp.sendNoContent(connection);
	}

	/**
	 * <code>POST mfa/disable</code>: stops asking for an authenticator code, with
	 * <code>{"password", "code"}</code>. Both are needed, so an open session
	 * alone cannot turn it off. Answers <code>204</code>, or <code>401</code>.
	 *
	 * @param connection {@link ServerHttpConnection}.
	 * @param sessions   {@link CognitoSessions}.
	 * @throws IOException If fails to write the response.
	 */
	@HttpAccess
	public void mfaDisable(ServerHttpConnection connection, CognitoSessions sessions) throws IOException {
		JsonNode body = SignInHttp.readJson(connection.getRequest());
		String password = body.path("password").asString(null);
		if (SignInHttp.isBlank(password)) {
			SignInHttp.sendError(connection, HttpStatus.BAD_REQUEST, "Provide password and code");
			return;
		}
		try {
			PasswordSessions.of(sessions).disableMfa(SignInHttp.sessionToken(connection), password, body.path("code").asString(null));
		} catch (LoginFailedException ex) {
			SignInHttp.sendError(connection, HttpStatus.UNAUTHORIZED, ex.getMessage());
			return;
		}
		SignInHttp.sendNoContent(connection);
	}

	/**
	 * Sets the cookie holding a sign in waiting for a further step.
	 *
	 * @param response        {@link HttpResponse}.
	 * @param challengeCookie Value. Empty with a zero age to clear the cookie.
	 * @param maxAge          Age of the cookie in seconds.
	 */
	private static void setChallengeCookie(HttpResponse response, String challengeCookie, long maxAge) {
		response.getCookies().setCookie(PasswordSessions.CHALLENGE_COOKIE, challengeCookie,
				(cookie) -> cookie.setHttpOnly(true).setSecure(true).setPath("/").setMaxAge(maxAge)
						.addExtension("SameSite=Strict"));
	}


}

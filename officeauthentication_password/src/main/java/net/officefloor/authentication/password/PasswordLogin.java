package net.officefloor.authentication.password;

import java.util.Map;

import net.officefloor.cloud.cognito.CognitoLogin;
import net.officefloor.cloud.cognito.LoginFailedException;
import net.officefloor.cloud.cognito.LoginTokens;
import net.officefloor.cloud.cognito.NotPermittedException;
import net.officefloor.web.security.HttpAccessControl;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AliasExistsException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AttributeType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFlowType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthenticationResultType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ChallengeNameType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CodeDeliveryDetailsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CodeMismatchException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.DeliveryMediumType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.EnableSoftwareTokenMfaException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExpiredCodeException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.GetUserResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.InitiateAuthResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.InvalidParameterException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.InvalidPasswordException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.NotAuthorizedException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.PasswordHistoryPolicyViolationException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.PasswordResetRequiredException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.RespondToAuthChallengeResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.SignUpResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserNotConfirmedException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserNotFoundException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UsernameExistsException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.VerifySoftwareTokenResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.VerifySoftwareTokenResponseType;

/**
 * Signs in to the user pool with a user name and password, through
 * {@link CognitoLogin}: signing in, with its authenticator app code or first
 * new password, signing up, a forgotten or changed password, an administrator
 * inviting a person, and the person's authenticator app.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordLogin {

	/**
	 * Obtains the {@link PasswordLogin} of a {@link CognitoLogin}.
	 *
	 * @param login {@link CognitoLogin}.
	 * @return {@link PasswordLogin}.
	 */
	public static PasswordLogin of(CognitoLogin login) {
		return new PasswordLogin(login);
	}

	/**
	 * {@link CognitoLogin}.
	 */
	private final CognitoLogin login;

	/**
	 * Instantiate.
	 *
	 * @param login {@link CognitoLogin}.
	 */
	private PasswordLogin(CognitoLogin login) {
		this.login = login;
	}

	/**
	 * Obtains the {@link CognitoLogin}.
	 *
	 * @return {@link CognitoLogin}.
	 */
	public CognitoLogin getCognitoLogin() {
		return this.login;
	}


	/**
	 * Message for a failed sign in. The same for an unknown user and a wrong
	 * password, so it does not reveal which users exist.
	 */
	public static final String INCORRECT_LOGIN = "Incorrect user name or password";

	/**
	 * Message for a wrong code, or an unknown user, when confirming a sign up or
	 * resetting a password. The same for both, so it does not reveal who has an
	 * account.
	 */
	public static final String INCORRECT_CODE_OR_USER = "Incorrect code or user name";

	/**
	 * A further step Cognito asks for before signing in.
	 */
	public static enum Challenge {

		/**
		 * The code from the user's authenticator app.
		 */
		MFA,

		/**
		 * A new password, on first signing in after an invitation.
		 */
		NEW_PASSWORD
	}

	/**
	 * Result of a step of signing in: either the tokens, or a further step.
	 */
	public static class LoginStep {

		private final LoginTokens tokens;

		private final String username;

		private final Challenge challenge;

		private final String challengeSession;

		private LoginStep(LoginTokens tokens, String username, Challenge challenge, String challengeSession) {
			this.tokens = tokens;
			this.username = username;
			this.challenge = challenge;
			this.challengeSession = challengeSession;
		}

		/**
		 * Indicates if an authenticator code is needed to finish signing in.
		 *
		 * @return <code>true</code> if an authenticator code is needed.
		 */
		public boolean isMfaRequired() {
			return this.challenge == Challenge.MFA;
		}

		/**
		 * Obtains the further step needed.
		 *
		 * @return {@link Challenge}, or <code>null</code> if signed in.
		 */
		public Challenge getChallenge() {
			return this.challenge;
		}

		/**
		 * Obtains the tokens, when signed in.
		 *
		 * @return {@link LoginTokens}, or <code>null</code> if a further step is
		 *         needed.
		 */
		public LoginTokens getTokens() {
			return this.tokens;
		}

		/**
		 * Obtains the user name Cognito knows the user by.
		 *
		 * @return User name.
		 */
		public String getUsername() {
			return this.username;
		}

		/**
		 * Obtains Cognito's session for answering the further step.
		 *
		 * @return Cognito's session, or <code>null</code> if signed in.
		 */
		public String getChallengeSession() {
			return this.challengeSession;
		}

		/**
		 * Obtains Cognito's session for answering with the authenticator code.
		 *
		 * @return Cognito's session, or <code>null</code> if signed in.
		 */
		public String getMfaSession() {
			return this.challengeSession;
		}

		@Override
		public String toString() {
			return "LoginStep[" + (this.challenge == null ? "signed in" : this.challenge) + ", ****]";
		}
	}

	/**
	 * Signs in with a user name and password, when the user has no
	 * authenticator. Use {@link #signIn(String, String)} to also support users
	 * with an authenticator.
	 *
	 * @param username User name.
	 * @param password Password.
	 * @return {@link LoginTokens}.
	 * @throws LoginFailedException If unable to sign in, or an authenticator code
	 *                              is needed.
	 */
	public LoginTokens login(String username, String password) throws LoginFailedException {
		LoginStep step = this.signIn(username, password);
		if (step.isMfaRequired()) {
			throw new LoginFailedException("Sign in needs an authenticator code", null);
		}
		return step.getTokens();
	}

	/**
	 * Starts signing in with a user name and password.
	 *
	 * @param username User name.
	 * @param password Password.
	 * @return {@link LoginStep}.
	 * @throws LoginFailedException If unable to sign in.
	 */
	public LoginStep signIn(String username, String password) throws LoginFailedException {
		InitiateAuthResponse response;
		try {
			response = this.login.getClient().initiateAuth((request) -> request.clientId(this.login.getClientId())
					.authFlow(AuthFlowType.USER_PASSWORD_AUTH)
					.authParameters(Map.of("USERNAME", username, "PASSWORD", password, "SECRET_HASH",
							this.login.secretHash(username))));
		} catch (NotAuthorizedException | UserNotFoundException ex) {
			throw new LoginFailedException(INCORRECT_LOGIN, ex);
		} catch (UserNotConfirmedException ex) {
			throw new LoginFailedException("User is not confirmed", ex);
		} catch (PasswordResetRequiredException ex) {
			throw new LoginFailedException("Password must be reset", ex);
		}

		return toStep(username, response.authenticationResult(), response.challengeName(),
				response.challengeParameters(), response.session(), response.challengeNameAsString());
	}

	/**
	 * Creates the {@link LoginStep} from Cognito's answer.
	 */
	private static LoginStep toStep(String username, AuthenticationResultType result, ChallengeNameType challenge,
			Map<String, String> parameters, String session, String challengeName) throws LoginFailedException {

		// Signed in
		if (result != null) {
			return new LoginStep(CognitoLogin.toTokens(result), username, null, null);
		}

		// Further step needed
		String cognitoUsername = (parameters == null) ? username
				: parameters.getOrDefault("USER_ID_FOR_SRP", parameters.getOrDefault("USERNAME", username));
		if (challenge == ChallengeNameType.SOFTWARE_TOKEN_MFA) {
			return new LoginStep(null, cognitoUsername, Challenge.MFA, session);
		}
		if (challenge == ChallengeNameType.NEW_PASSWORD_REQUIRED) {
			return new LoginStep(null, cognitoUsername, Challenge.NEW_PASSWORD, session);
		}
		throw new LoginFailedException("Sign in needs a further step not yet supported: " + challengeName, null);
	}

	/**
	 * Sets the user's own password, on first signing in after an invitation.
	 *
	 * @param username         User name from the {@link LoginStep}.
	 * @param challengeSession Cognito's session from the {@link LoginStep}.
	 * @param newPassword      New password.
	 * @return {@link LoginStep}, which may still ask for an authenticator code.
	 * @throws LoginFailedException If the password is not acceptable, or the sign
	 *                              in has expired.
	 */
	public LoginStep respondToNewPassword(String username, String challengeSession, String newPassword)
			throws LoginFailedException {
		RespondToAuthChallengeResponse response;
		try {
			response = this.login.getClient().respondToAuthChallenge((request) -> request
					.clientId(this.login.getClientId()).challengeName(ChallengeNameType.NEW_PASSWORD_REQUIRED)
					.session(challengeSession).challengeResponses(Map.of("USERNAME", username, "NEW_PASSWORD",
							newPassword, "SECRET_HASH", this.login.secretHash(username))));
		} catch (InvalidPasswordException ex) {
			throw new PasswordException(ex);
		} catch (NotAuthorizedException | ExpiredCodeException | CodeMismatchException ex) {
			throw new LoginFailedException(CognitoLogin.SIGN_IN_EXPIRED, ex);
		}
		return toStep(username, response.authenticationResult(), response.challengeName(),
				response.challengeParameters(), response.session(), response.challengeNameAsString());
	}

	/**
	 * <p>
	 * Signs a new user up. Cognito emails a code to confirm the email, given to
	 * {@link #confirmSignUp(String, String)}.
	 * <p>
	 * The user pool must allow users to sign themselves up.
	 *
	 * @param username User name. Not an email address, as the email is an alias.
	 * @param password Password.
	 * @param email    Email.
	 * @return Where the code was sent, masked, such as <code>j***@e***</code>.
	 * @throws LoginFailedException If unable to sign up.
	 */
	public String signUp(String username, String password, String email) throws LoginFailedException {
		try {
			SignUpResponse response = this.login.getClient().signUp((request) -> request.clientId(this.login.getClientId())
					.username(username).password(password)
					.userAttributes(AttributeType.builder().name("email").value(email).build())
					.secretHash(this.login.secretHash(username)));
			return destination(response.codeDeliveryDetails());
		} catch (UsernameExistsException | AliasExistsException ex) {
			throw new LoginFailedException("That user name is taken", ex);
		} catch (InvalidPasswordException ex) {
			throw new PasswordException(ex);
		} catch (InvalidParameterException ex) {
			throw new LoginFailedException("Check the user name and email", ex);
		} catch (NotAuthorizedException ex) {
			throw new LoginFailedException("Sign up is not available", ex);
		}
	}

	/**
	 * Confirms a sign up with the code emailed to the user.
	 *
	 * @param username User name.
	 * @param code     Code from the email.
	 * @throws EmailTakenException  If the email already has an account.
	 * @throws LoginFailedException If the code is wrong or expired.
	 */
	public void confirmSignUp(String username, String code) throws LoginFailedException {
		try {
			this.login.getClient().confirmSignUp((request) -> request.clientId(this.login.getClientId()).username(username)
					.confirmationCode(code).secretHash(this.login.secretHash(username)));
		} catch (AliasExistsException ex) {
			throw new EmailTakenException(ex);
		} catch (CodeMismatchException | ExpiredCodeException | InvalidParameterException | NotAuthorizedException
				| UserNotFoundException ex) {
			throw new LoginFailedException(INCORRECT_CODE_OR_USER, ex);
		}
	}

	/**
	 * Emails a new sign up code.
	 *
	 * @param username User name.
	 */
	public void resendSignUpCode(String username) {
		try {
			this.login.getClient().resendConfirmationCode((request) -> request.clientId(this.login.getClientId())
					.username(username).secretHash(this.login.secretHash(username)));
		} catch (UserNotFoundException | InvalidParameterException | NotAuthorizedException ex) {
			// Same answer whether or not the user exists
		}
	}

	/**
	 * Emails a code to reset the password. Answers the same whether or not the
	 * user exists, so it does not reveal who has an account.
	 *
	 * @param username User name, or verified email.
	 */
	public void forgotPassword(String username) {
		try {
			this.login.getClient().forgotPassword((request) -> request.clientId(this.login.getClientId()).username(username)
					.secretHash(this.login.secretHash(username)));
		} catch (UserNotFoundException | InvalidParameterException | NotAuthorizedException ex) {
			// Same answer whether or not the user exists
		}
	}

	/**
	 * Sets a new password with the code emailed by
	 * {@link #forgotPassword(String)}.
	 *
	 * @param username    User name, or verified email, as given to
	 *                    {@link #forgotPassword(String)}.
	 * @param code        Code from the email.
	 * @param newPassword New password.
	 * @throws LoginFailedException If the code is wrong or expired, or the
	 *                              password is not acceptable.
	 */
	public void confirmForgotPassword(String username, String code, String newPassword) throws LoginFailedException {
		try {
			this.login.getClient().confirmForgotPassword((request) -> request.clientId(this.login.getClientId())
					.username(username).confirmationCode(code).password(newPassword)
					.secretHash(this.login.secretHash(username)));
		} catch (InvalidPasswordException ex) {
			throw new PasswordException(ex);
		} catch (CodeMismatchException | ExpiredCodeException | InvalidParameterException | NotAuthorizedException
				| UserNotFoundException ex) {
			throw new LoginFailedException(INCORRECT_CODE_OR_USER, ex);
		}
	}

	/**
	 * Changes the signed in user's password.
	 *
	 * @param accessToken      Access token of the user.
	 * @param previousPassword Current password.
	 * @param newPassword      New password.
	 * @throws LoginFailedException If the current password is wrong, or the new
	 *                              one is not acceptable.
	 */
	public void changePassword(String accessToken, String previousPassword, String newPassword)
			throws LoginFailedException {
		try {
			this.login.getClient().changePassword((request) -> request.accessToken(accessToken)
					.previousPassword(previousPassword).proposedPassword(newPassword));
		} catch (InvalidPasswordException | PasswordHistoryPolicyViolationException ex) {
			throw new PasswordException(ex);
		} catch (NotAuthorizedException | InvalidParameterException ex) {
			throw new LoginFailedException("Incorrect password", ex);
		}
	}

	/**
	 * <p>
	 * Invites a user. Cognito emails a temporary password, which the user
	 * replaces on first signing in.
	 * <p>
	 * The signed in user must have the administrator role, from
	 * {@link #getAdminRole()}. Inviting only creates the user. It gives no roles:
	 * granting roles is a separate action, so inviting cannot be used to create
	 * more administrators. The email is marked verified, as receiving the
	 * temporary password proves it.
	 *
	 * @param caller   {@link HttpAccessControl} of the signed in user inviting.
	 * @param username User name. Not an email address, as the email is an alias.
	 * @param email    Email.
	 * @throws NotPermittedException If the signed in user does not have the
	 *                               administrator role.
	 * @throws LoginFailedException  If the user name or email is taken or not
	 *                               valid.
	 */
	public void invite(HttpAccessControl caller, String username, String email)
			throws NotPermittedException, LoginFailedException {
		String role = this.login.getAdminRole();
		if ((caller == null) || (!caller.inRole(role))) {
			throw new NotPermittedException(role);
		}
		try {
			this.login.getClient().adminCreateUser((request) -> request.userPoolId(this.login.getUserPoolId())
					.username(username).desiredDeliveryMediums(DeliveryMediumType.EMAIL)
					.userAttributes(AttributeType.builder().name("email").value(email).build(),
							AttributeType.builder().name("email_verified").value("true").build()));
		} catch (UsernameExistsException | AliasExistsException ex) {
			throw new LoginFailedException("That user name or email is taken", ex);
		} catch (InvalidParameterException ex) {
			throw new LoginFailedException("Check the user name and email", ex);
		}
	}

	/**
	 * Indicates whether users may sign themselves up.
	 *
	 * @return <code>true</code> if users may sign themselves up.
	 */
	public boolean isSignUpEnabled() {
		return Boolean.parseBoolean(this.login.getSetting(PasswordSignIn.PROPERTY_SIGN_UP));
	}

	/**
	 * Obtains where a code was sent, masked by Cognito.
	 */
	private static String destination(CodeDeliveryDetailsType details) {
		return (details == null) ? null : details.destination();
	}

	/**
	 * Finishes signing in with the code from the user's authenticator app.
	 *
	 * @param username   User name from the {@link LoginStep}.
	 * @param mfaSession Cognito's session from the {@link LoginStep}.
	 * @param code       Code from the authenticator app.
	 * @return {@link LoginTokens}.
	 * @throws MfaCodeException     If the code is wrong. The user may try again.
	 * @throws LoginFailedException If the sign in has expired.
	 */
	public LoginTokens respondToMfa(String username, String mfaSession, String code) throws LoginFailedException {
		RespondToAuthChallengeResponse response;
		try {
			response = this.login.getClient().respondToAuthChallenge((request) -> request
					.clientId(this.login.getClientId()).challengeName(ChallengeNameType.SOFTWARE_TOKEN_MFA)
					.session(mfaSession).challengeResponses(Map.of("USERNAME", username, "SOFTWARE_TOKEN_MFA_CODE",
							code, "SECRET_HASH", this.login.secretHash(username))));
		} catch (CodeMismatchException | ExpiredCodeException | InvalidParameterException ex) {
			// Wrong, or already used (try the next code)
			throw new MfaCodeException(ex);
		} catch (NotAuthorizedException ex) {
			throw new LoginFailedException(CognitoLogin.SIGN_IN_EXPIRED, ex);
		}
		if (response.authenticationResult() == null) {
			throw new LoginFailedException(
					"Sign in needs a further step not yet supported: " + response.challengeNameAsString(), null);
		}
		return CognitoLogin.toTokens(response.authenticationResult());
	}

	/**
	 * Starts setting up an authenticator app for the signed in user.
	 *
	 * @param accessToken Access token of the user.
	 * @return Secret to enter into the authenticator app, in base32.
	 */
	public String associateSoftwareToken(String accessToken) {
		return this.login.getClient().associateSoftwareToken((request) -> request.accessToken(accessToken))
				.secretCode();
	}

	/**
	 * Finishes setting up an authenticator app, with a code it shows, and turns
	 * on asking for its code at sign in.
	 *
	 * @param accessToken Access token of the user.
	 * @param code        Code from the authenticator app.
	 * @throws MfaCodeException If the code is wrong.
	 */
	public void verifySoftwareToken(String accessToken, String code) throws MfaCodeException {
		VerifySoftwareTokenResponse response;
		try {
			response = this.login.getClient().verifySoftwareToken((request) -> request.accessToken(accessToken)
					.userCode(code).friendlyDeviceName("Authenticator"));
		} catch (CodeMismatchException | EnableSoftwareTokenMfaException | InvalidParameterException ex) {
			throw new MfaCodeException(ex);
		}
		if (response.status() != VerifySoftwareTokenResponseType.SUCCESS) {
			throw new MfaCodeException(null);
		}
		this.login.getClient().setUserMFAPreference((request) -> request.accessToken(accessToken)
				.softwareTokenMfaSettings((settings) -> settings.enabled(true).preferredMfa(true)));
	}

	/**
	 * Stops asking for an authenticator code at sign in.
	 *
	 * @param accessToken Access token of the user.
	 */
	public void disableSoftwareToken(String accessToken) {
		this.login.getClient().setUserMFAPreference((request) -> request.accessToken(accessToken)
				.softwareTokenMfaSettings((settings) -> settings.enabled(false).preferredMfa(false)));
	}

	/**
	 * Indicates whether an authenticator code is asked for at sign in.
	 *
	 * @param accessToken Access token of the user.
	 * @return <code>true</code> if an authenticator code is asked for.
	 */
	public boolean isSoftwareTokenEnabled(String accessToken) {
		GetUserResponse user = this.login.getClient().getUser((request) -> request.accessToken(accessToken));
		return user.hasUserMFASettingList()
				&& user.userMFASettingList().contains(ChallengeNameType.SOFTWARE_TOKEN_MFA.toString());
	}

	/**
	 * Obtains the name shown for this application in authenticator apps.
	 *
	 * @return Name shown in authenticator apps.
	 */
	public String getMfaIssuer() {
		String issuer = this.login.getSetting(PasswordSignIn.PROPERTY_MFA_ISSUER);
		return ((issuer == null) || issuer.isBlank()) ? PasswordSignIn.DEFAULT_MFA_ISSUER : issuer;
	}


}

package net.officefloor.authentication.password;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import net.officefloor.cloud.cloudformation.ComponentSettings;
import net.officefloor.cloud.cloudformation.AwsDeployment;
import net.officefloor.cloud.cloudformation.CloudFormationTemplate;
import net.officefloor.cloud.cloudformation.ContentSecurityPolicy;
import net.officefloor.cloud.cognito.CognitoUserPoolSettings;
import net.officefloor.cloud.cognito.SignInEndpoints;
import net.officefloor.cloud.cognito.SignInPlugIn;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AccountRecoverySettingType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CreateUserPoolClientRequest;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CreateUserPoolRequest;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.RecoveryOptionNameType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolMfaType;

/**
 * <p>
 * Signing in with a user name and password, with its invitations, signing up,
 * a forgotten or changed password, and codes from an authenticator app.
 * <p>
 * Its endpoints are those of {@link PasswordEndpoints}, each slowed by AWS WAF
 * for each address, as Cognito's lockout of each user is a second protection.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordSignIn implements SignInPlugIn {

	/**
	 * Identifier.
	 */
	public static final String ID = "password";

	/**
	 * Name of the component, as in the catalogue.
	 */
	public static final String COMPONENT = ID;

	/**
	 * File of its settings, such as <code>mfa.issuer</code>, which Java may
	 * still give.
	 */
	public static final String SETTINGS_FILE = ComponentSettings.file("officeauthentication", COMPONENT);

	/**
	 * Property for the name shown for this application in authenticator apps.
	 */
	public static final String PROPERTY_MFA_ISSUER = "mfa.issuer";

	/**
	 * Default name shown in authenticator apps.
	 */
	public static final String DEFAULT_MFA_ISSUER = "OfficeCloud";

	/**
	 * Property to let users sign themselves up. <code>false</code> by default.
	 * Sets up the user pool to allow it.
	 */
	public static final String PROPERTY_SIGN_UP = "sign.up";

	/**
	 * Most sign in requests from one address in five minutes.
	 */
	public static final int SIGN_IN_RATE_LIMIT = 20;

	/**
	 * Most requests sending an email from one address in five minutes.
	 */
	public static final int SEND_EMAIL_RATE_LIMIT = 10;

	/**
	 * Most requests checking an emailed code from one address in five minutes.
	 */
	public static final int CHECK_CODE_RATE_LIMIT = 10;

	/*
	 * ===================== SignInPlugIn =====================
	 */

	@Override
	public String getId() {
		return ID;
	}

	@Override
	public Optional<String> getSettingsFile() {
		return Optional.of(SETTINGS_FILE);
	}

	@Override
	public boolean isAdministratorByPassword() {
		return true;
	}

	@Override
	public void userPool(CreateUserPoolRequest.Builder request, Function<String, String> settings) {
		boolean isSignUp = Boolean.parseBoolean(settings.apply(PROPERTY_SIGN_UP));
		request

				// Length matters, not the kinds of characters
				.policies((policies) -> policies.passwordPolicy((password) -> password
						.minimumLength(CognitoUserPoolSettings.MINIMUM_PASSWORD_LENGTH).requireLowercase(false)
						.requireUppercase(false).requireNumbers(false).requireSymbols(false)
						.temporaryPasswordValidityDays(CognitoUserPoolSettings.TEMPORARY_PASSWORD_DAYS)
						.passwordHistorySize(CognitoUserPoolSettings.PASSWORD_HISTORY_SIZE)))

				// Users are invited by the application, unless they may sign up
				.adminCreateUserConfig((admin) -> admin.allowAdminCreateUserOnly(!isSignUp))

				// Recover an account by verified email only, never by text message
				.accountRecoverySetting(AccountRecoverySettingType.builder()
						.recoveryMechanisms((mechanism) -> mechanism.name(RecoveryOptionNameType.VERIFIED_EMAIL)
								.priority(1))
						.build());
	}

	@Override
	public void appClient(CreateUserPoolClientRequest.Builder request) {
		List<ExplicitAuthFlowsType> flows = new ArrayList<>(request.build().explicitAuthFlows());
		flows.add(0, ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH);
		request.explicitAuthFlows(flows);
	}

	@Override
	public void afterUserPool(CognitoIdentityProviderClient cognito, String userPoolId) {

		// Authenticator app MFA, which the template cannot turn on
		cognito.setUserPoolMfaConfig((request) -> request.userPoolId(userPoolId)
				.mfaConfiguration(UserPoolMfaType.OPTIONAL).softwareTokenMfaConfiguration((totp) -> totp.enabled(true)));
	}

	@Override
	public void endpoints(SignInEndpoints endpoints) {
		Class<?> type = PasswordEndpoints.class;

		// Signing in
		endpoints.endpoint("POST", "/login", type, "login");
		endpoints.endpoint("POST", "/login/mfa", type, "loginMfa");
		endpoints.endpoint("POST", "/login/password", type, "loginPassword");

		// The signed in person's authenticator app
		endpoints.endpoint("GET", "/mfa", type, "mfa");
		endpoints.endpoint("POST", "/mfa/setup", type, "mfaSetup");
		endpoints.endpoint("POST", "/mfa/confirm", type, "mfaConfirm");
		endpoints.endpoint("POST", "/mfa/disable", type, "mfaDisable");

		// Signing up, each email sent only after a check that it is a person
		endpoints.endpoint("POST", "/signup", type, "signUp");
		endpoints.endpoint("POST", "/signup/confirm", type, "signUpConfirm");
		endpoints.endpoint("POST", "/signup/resend", type, "signUpResend");
		endpoints.endpoint("GET", "/captcha", type, "captcha");

		// A forgotten or changed password
		endpoints.endpoint("POST", "/password/forgot", type, "passwordForgot");
		endpoints.endpoint("POST", "/password/reset", type, "passwordReset");
		endpoints.endpoint("POST", "/password/change", type, "passwordChange");

		// An administrator inviting a person
		endpoints.endpoint("POST", "/users", type, "inviteUser");

		// Sending an email to someone not signed in needs reCAPTCHA
		AwsDeployment.getCurrent().ifPresent((deployment) -> describeRecaptcha(deployment.getTemplate()));

		// Slow password guessing and email floods from one address
		endpoints.rateLimit("SignIn", SIGN_IN_RATE_LIMIT, "POST",
				List.of("/login", "/login/mfa", "/login/password"));
		endpoints.rateLimit("SendEmail", SEND_EMAIL_RATE_LIMIT, "POST",
				List.of("/signup", "/signup/resend", "/password/forgot"));
		endpoints.rateLimit("CheckCode", CHECK_CODE_RATE_LIMIT, "POST", List.of("/signup/confirm", "/password/reset"));

		// Where a seed user signs in, for a tool running the application locally
		endpoints.seedSignIn("/login");
	}

	/**
	 * Describes what reCAPTCHA needs: its keys, what the page may load, and what
	 * stands in for it locally.
	 */
	private static void describeRecaptcha(CloudFormationTemplate template) {
		template.requireSecret(Recaptcha.SITE_KEY, CloudFormationTemplate.SecretSource.PROVIDED,
				PasswordInstaller.SITE_KEY_DESCRIPTION, CloudFormationTemplate.LocalSecret.TEXT);
		template.requireSecret(Recaptcha.SECRET_KEY, CloudFormationTemplate.SecretSource.PROVIDED,
				PasswordInstaller.SECRET_KEY_DESCRIPTION, CloudFormationTemplate.LocalSecret.TEXT);

		// As Google lists them
		ContentSecurityPolicy policy = ContentSecurityPolicy.of(template);
		policy.allow("script-src", "https://www.google.com/recaptcha/");
		policy.allow("script-src", "https://www.gstatic.com/recaptcha/");
		policy.allow("frame-src", "https://www.google.com/recaptcha/");
		policy.allow("frame-src", "https://recaptcha.google.com/recaptcha/");
		policy.allow("connect-src", "https://www.google.com/recaptcha/");

		template.localStandIn(RecaptchaLocal.TYPE, RecaptchaLocal.TYPE, Map.of());
	}

}

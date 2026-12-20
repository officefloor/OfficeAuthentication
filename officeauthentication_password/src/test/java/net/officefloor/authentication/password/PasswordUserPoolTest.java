package net.officefloor.authentication.password;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import net.officefloor.cloud.cognito.CognitoLogin;
import net.officefloor.cloud.cognito.CognitoLoginManagedObjectSource;
import net.officefloor.cloud.cognito.CognitoUserPoolSettings;
import net.officefloor.cloud.cognito.LoginFailedException;
import java.util.List;
import java.util.Set;

import net.officefloor.cloud.ses.test.EmailExtension;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.extension.RegisterExtension;

import net.officefloor.cloud.cognito.test.CognitoExtension;
import net.officefloor.cloud.awsemulator.AwsEmulatorExtension;
import net.officefloor.cloud.awsemulator.UsesAwsEmulatorTest;
import net.officefloor.cloud.secrets.Secret;
import net.officefloor.cloud.secrets.test.SecretsExtension;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AliasAttributeType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.EmailSendingAccountType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.GetUserPoolMfaConfigResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.InvalidPasswordException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.PasswordHistoryPolicyViolationException;
import software.amazon.awssdk.services.cognitoidentityprovider.model.PasswordPolicyType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.PreventUserExistenceErrorTypes;
import software.amazon.awssdk.services.cognitoidentityprovider.model.RecoveryOptionNameType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.TimeUnitsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolClientType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolMfaType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolTierType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.VerifiedAttributeType;

/**
 * Tests the user pool settings of {@link PasswordSignIn}, against AWS Emulator.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordUserPoolTest {

	private static final String USER = "settings-user";

	private static final String PASSWORD_USER = "password-user";

	private static final String PASSWORD = "Local-Passw0rd!";

	@RegisterExtension
	@Order(1)
	static final AwsEmulatorExtension emulator = new AwsEmulatorExtension();

	@RegisterExtension
	@Order(2)
	static final SecretsExtension secrets = new SecretsExtension(emulator);

	@RegisterExtension
	@Order(3)
	static final CognitoExtension cognito = new CognitoExtension(emulator, secrets).user(USER, PASSWORD)
			.user(PASSWORD_USER, PASSWORD);

	private static UserPoolType userPool() {
		return cognito.getClient().describeUserPool((request) -> request.userPoolId(cognito.getUserPoolId()))
				.userPool();
	}

	private static UserPoolClientType appClient() {
		return cognito.getClient().describeUserPoolClient(
				(request) -> request.userPoolId(cognito.getUserPoolId()).clientId(cognito.getClientId()))
				.userPoolClient();
	}

	private static CognitoLogin login() {
		return cognito.getLogin();
	}

	@UsesAwsEmulatorTest
	public void userPool_settings() {
		UserPoolType pool = userPool();
		assertEquals(UserPoolMfaType.OPTIONAL, pool.mfaConfiguration(), "Each user may turn on MFA");
		GetUserPoolMfaConfigResponse mfa = cognito.getClient()
				.getUserPoolMfaConfig((request) -> request.userPoolId(cognito.getUserPoolId()));
		assertEquals(UserPoolMfaType.OPTIONAL, mfa.mfaConfiguration());
		assertTrue(mfa.softwareTokenMfaConfiguration().enabled(), "Authenticator apps");
		assertTrue((mfa.smsMfaConfiguration() == null) || (mfa.smsMfaConfiguration().smsConfiguration() == null),
				"Never text messages");
		assertTrue(pool.adminCreateUserConfig().allowAdminCreateUserOnly(), "No self sign up");
		assertEquals(1, pool.accountRecoverySetting().recoveryMechanisms().size());
		assertEquals(RecoveryOptionNameType.VERIFIED_EMAIL,
				pool.accountRecoverySetting().recoveryMechanisms().get(0).name(), "Email recovery only");

		PasswordPolicyType password = pool.policies().passwordPolicy();
		assertEquals(CognitoUserPoolSettings.MINIMUM_PASSWORD_LENGTH, password.minimumLength());
		assertFalse(password.requireLowercase());
		assertFalse(password.requireUppercase());
		assertFalse(password.requireNumbers());
		assertFalse(password.requireSymbols());
		assertEquals(CognitoUserPoolSettings.TEMPORARY_PASSWORD_DAYS, password.temporaryPasswordValidityDays());
		assertEquals(CognitoUserPoolSettings.PASSWORD_HISTORY_SIZE, password.passwordHistorySize());
	}


	@UsesAwsEmulatorTest
	public void appClient_settings() {
		UserPoolClientType client = appClient();
		assertTrue(client.explicitAuthFlows().contains(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH),
				"Signs in with the user name and password");
		assertTrue(client.explicitAuthFlows().contains(ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH),
				"Keeps the base's refreshing");
	}

	@UsesAwsEmulatorTest
	public void passwordPolicy() {
		CognitoIdentityProviderClient client = cognito.getClient();
		assertThrows(InvalidPasswordException.class,
				() -> client.adminSetUserPassword((request) -> request.userPoolId(cognito.getUserPoolId())
						.username(PASSWORD_USER).password("elevenlette").permanent(true)));

		// Length alone is enough, with no rules on kinds of characters
		client.adminSetUserPassword((request) -> request.userPoolId(cognito.getUserPoolId())
				.username(PASSWORD_USER).password("twelveletter").permanent(true));

		// Earlier passwords may not be reused
		assertThrows(PasswordHistoryPolicyViolationException.class,
				() -> client.adminSetUserPassword((request) -> request.userPoolId(cognito.getUserPoolId())
						.username(PASSWORD_USER).password(PASSWORD).permanent(true)));
	}

	@UsesAwsEmulatorTest
	public void unknownUserSameAsWrongPassword() {
		CognitoLogin login = login();
		LoginFailedException unknown = assertThrows(LoginFailedException.class,
				() -> PasswordLogin.of(login).login("no-such-user", PASSWORD));
		LoginFailedException wrong = assertThrows(LoginFailedException.class,
				() -> PasswordLogin.of(login).login(USER, "Wrong-Passw0rd!"));
		assertEquals(PasswordLogin.INCORRECT_LOGIN, unknown.getMessage());
		assertEquals(wrong.getMessage(), unknown.getMessage());
		assertEquals(wrong.getCause().getClass(), unknown.getCause().getClass(), "Cognito gives the same error");
	}

	@UsesAwsEmulatorTest
	public void userNameIgnoresCase() throws Exception {
		assertNotNull(PasswordLogin.of(login()).login(USER.toUpperCase(), PASSWORD).getAccessToken());
	}

}

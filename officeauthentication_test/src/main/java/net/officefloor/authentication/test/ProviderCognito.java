package net.officefloor.authentication.test;

import java.lang.reflect.Constructor;

import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

import net.officefloor.cloud.awsemulator.AbstractAwsEmulatorConnectJunit;
import net.officefloor.cloud.cognito.provider.SignInProvider;
import net.officefloor.cloud.cognito.test.CognitoExtension;
import net.officefloor.cloud.secrets.test.SecretsExtension;

/**
 * A {@link CognitoExtension} made for each {@link ProviderPlugInTest}, with its
 * provider and a test user, as the provider is known only once its test class
 * runs.
 *
 * @author Daniel Sagenschneider
 */
public class ProviderCognito implements BeforeAllCallback, BeforeEachCallback, AfterEachCallback, AfterAllCallback {

	/**
	 * Test user signed in as through the provider.
	 */
	public static final String USER = "provider-user";

	/**
	 * Password of the test user, which the stand in uses to obtain real tokens
	 * from AWS Emulator. Never typed when signing in through the provider.
	 */
	public static final String PASSWORD = "Local-Passw0rd!";

	/**
	 * Address the browser returns to.
	 */
	public static final String CALLBACK = "https://app.example.com/auth/callback";

	private final AbstractAwsEmulatorConnectJunit emulator;

	private final SecretsExtension secrets;

	private CognitoExtension cognito;

	private SignInProvider provider;

	/**
	 * Instantiate.
	 *
	 * @param emulator AWS Emulator.
	 * @param secrets  {@link SecretsExtension}.
	 */
	public ProviderCognito(AbstractAwsEmulatorConnectJunit emulator, SecretsExtension secrets) {
		this.emulator = emulator;
		this.secrets = secrets;
	}

	/**
	 * Obtains the {@link CognitoExtension} of the running test class.
	 *
	 * @return {@link CognitoExtension}.
	 */
	public CognitoExtension getCognito() {
		if (this.cognito == null) {
			throw new IllegalStateException("Only while a " + ProviderPlugInTest.class.getSimpleName() + " runs");
		}
		return this.cognito;
	}

	/**
	 * Obtains the {@link SignInProvider} of the running test class.
	 *
	 * @return {@link SignInProvider}.
	 */
	public SignInProvider getProvider() {
		return this.provider;
	}

	@Override
	public void beforeAll(ExtensionContext context) throws Exception {
		Class<?> testClass = context.getRequiredTestClass();
		Constructor<?> constructor = testClass.getDeclaredConstructor();
		constructor.setAccessible(true);
		ProviderPlugInTest test = (ProviderPlugInTest) constructor.newInstance();
		this.provider = test.createPlugIn().getSignInProvider()
				.orElseThrow(() -> new IllegalStateException(testClass.getName() + " tests no provider"));
		this.cognito = new CognitoExtension(this.emulator, this.secrets).user(USER, PASSWORD).callbackUrl(CALLBACK)
				.signInProvider(this.provider);
		this.cognito.beforeAll(context);
	}

	@Override
	public void beforeEach(ExtensionContext context) throws Exception {
		this.cognito.beforeEach(context);
	}

	@Override
	public void afterEach(ExtensionContext context) throws Exception {
		this.cognito.afterEach(context);
	}

	@Override
	public void afterAll(ExtensionContext context) throws Exception {
		try {
			this.cognito.afterAll(context);
		} finally {
			this.cognito = null;
			this.provider = null;
		}
	}

}

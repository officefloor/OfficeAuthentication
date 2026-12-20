package net.officefloor.authentication.test;

import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.cloud.cognito.SignInPlugIn;

/**
 * Runs the test kit on a provider of its own, as every provider's plug in does.
 *
 * @author Daniel Sagenschneider
 */
public class ExampleProviderPlugInTest extends ProviderPlugInTest {

	@Override
	protected SignInPlugIn createPlugIn() {
		return new ExampleSignIn();
	}

	@Override
	protected ProviderInstaller createInstaller() {
		return new ExampleInstaller();
	}

}

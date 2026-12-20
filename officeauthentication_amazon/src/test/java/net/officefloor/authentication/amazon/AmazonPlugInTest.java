package net.officefloor.authentication.amazon;

import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.authentication.test.ProviderPlugInTest;
import net.officefloor.cloud.cognito.SignInPlugIn;

/**
 * Runs the test kit every provider's plug in runs.
 *
 * @author Daniel Sagenschneider
 */
public class AmazonPlugInTest extends ProviderPlugInTest {

	@Override
	protected SignInPlugIn createPlugIn() {
		return new AmazonSignIn();
	}

	@Override
	protected ProviderInstaller createInstaller() {
		return new AmazonInstaller();
	}

}

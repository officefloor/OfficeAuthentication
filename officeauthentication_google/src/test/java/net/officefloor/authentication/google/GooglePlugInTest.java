package net.officefloor.authentication.google;

import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.authentication.test.ProviderPlugInTest;
import net.officefloor.cloud.cognito.SignInPlugIn;

/**
 * Runs the test kit every provider's plug in runs.
 *
 * @author Daniel Sagenschneider
 */
public class GooglePlugInTest extends ProviderPlugInTest {

	@Override
	protected SignInPlugIn createPlugIn() {
		return new GoogleSignIn();
	}

	@Override
	protected ProviderInstaller createInstaller() {
		return new GoogleInstaller();
	}

}

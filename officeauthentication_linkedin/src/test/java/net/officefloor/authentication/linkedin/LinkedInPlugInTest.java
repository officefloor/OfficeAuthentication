package net.officefloor.authentication.linkedin;

import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.authentication.test.ProviderPlugInTest;
import net.officefloor.cloud.cognito.SignInPlugIn;

/**
 * Runs the test kit every provider's plug in runs.
 *
 * @author Daniel Sagenschneider
 */
public class LinkedInPlugInTest extends ProviderPlugInTest {

	@Override
	protected SignInPlugIn createPlugIn() {
		return new LinkedInSignIn();
	}

	@Override
	protected ProviderInstaller createInstaller() {
		return new LinkedInInstaller();
	}

}

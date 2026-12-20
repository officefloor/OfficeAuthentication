package net.officefloor.authentication.password;

import net.officefloor.authentication.test.SignInPlugInTest;
import net.officefloor.cloud.cognito.SignInPlugIn;

/**
 * Runs the test kit every sign in plug in runs.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordPlugInTest extends SignInPlugInTest {

	@Override
	protected SignInPlugIn createPlugIn() {
		return new PasswordSignIn();
	}

}

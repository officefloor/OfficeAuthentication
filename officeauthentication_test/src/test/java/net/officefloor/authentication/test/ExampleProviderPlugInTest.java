package net.officefloor.authentication.test;

import java.util.Optional;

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
		return new ProviderInstaller(new ExampleSignIn()) {

			@Override
			protected String describeSecret(String detail) {
				return "The " + detail + " of the client, in the provider's console";
			}

			@Override
			protected String describeRedirect() {
				return "Redirect addresses, in the provider's console";
			}

			@Override
			protected Optional<String> describeOrigin() {
				return Optional.of("Origins, in the provider's console");
			}
		};
	}

}

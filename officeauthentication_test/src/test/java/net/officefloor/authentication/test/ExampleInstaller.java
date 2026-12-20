package net.officefloor.authentication.test;

import java.util.Optional;

import net.officefloor.authentication.provider.ProviderInstaller;

/**
 * Installer of {@link ExampleSignIn}, only for testing the kit itself.
 *
 * @author Daniel Sagenschneider
 */
public class ExampleInstaller extends ProviderInstaller {

	/**
	 * Instantiate.
	 */
	public ExampleInstaller() {
		super(new ExampleSignIn());
	}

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

}

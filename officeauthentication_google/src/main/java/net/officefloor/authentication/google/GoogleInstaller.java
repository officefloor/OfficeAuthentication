package net.officefloor.authentication.google;

import java.util.Optional;

import net.officefloor.authentication.provider.ProviderInstaller;

/**
 * Installs signing in with Google: what the person collects from
 * Google's console, and the addresses it asks for.
 *
 * @author Daniel Sagenschneider
 */
public class GoogleInstaller extends ProviderInstaller {

	/**
	 * Instantiate.
	 */
	public GoogleInstaller() {
		super(new GoogleSignIn());
	}

	@Override
	protected String describeSecret(String detail) {
		switch (detail) {
		case "client_id":
			return "The Client ID of the OAuth client, under Clients in Google Auth Platform, in Google Cloud's console";
		case "client_secret":
			return "The Client secret of the same OAuth client, shown as it is made, or on its own page";
		default:
			throw new IllegalArgumentException("Google issues no " + detail);
		}
	}

	@Override
	protected String describeRedirect() {
		return "Authorised redirect URIs, of the OAuth client in Google Cloud's console";
	}

	@Override
	protected Optional<String> describeOrigin() {
		return Optional.of("Authorised JavaScript origins, of the OAuth client in Google Cloud's console");
	}

}

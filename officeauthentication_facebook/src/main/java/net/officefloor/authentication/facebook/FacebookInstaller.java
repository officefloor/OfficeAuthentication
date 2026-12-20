package net.officefloor.authentication.facebook;

import net.officefloor.authentication.provider.ProviderInstaller;

/**
 * Installs signing in with Facebook: what the person collects from
 * Facebook's console, and the addresses it asks for.
 *
 * @author Daniel Sagenschneider
 */
public class FacebookInstaller extends ProviderInstaller {

	/**
	 * Instantiate.
	 */
	public FacebookInstaller() {
		super(new FacebookSignIn());
	}

	@Override
	protected String describeSecret(String detail) {
		switch (detail) {
		case "client_id":
			return "The App ID, under App settings, Basic, of the app in Meta for Developers";
		case "client_secret":
			return "The App secret, under App settings, Basic, shown once the person enters their Facebook password";
		default:
			throw new IllegalArgumentException("Facebook issues no " + detail);
		}
	}

	@Override
	protected String describeRedirect() {
		return "Valid OAuth Redirect URIs, under Facebook Login, Settings, of the app in Meta for Developers";
	}

}

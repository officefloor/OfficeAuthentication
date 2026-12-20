package net.officefloor.authentication.linkedin;

import net.officefloor.authentication.provider.ProviderInstaller;

/**
 * Installs signing in with LinkedIn: what the person collects from
 * LinkedIn's console, and the addresses it asks for.
 *
 * @author Daniel Sagenschneider
 */
public class LinkedInInstaller extends ProviderInstaller {

	/**
	 * Instantiate.
	 */
	public LinkedInInstaller() {
		super(new LinkedInSignIn());
	}

	@Override
	protected String describeSecret(String detail) {
		switch (detail) {
		case "client_id":
			return "The Client ID, under Auth of the app in LinkedIn's developer portal";
		case "client_secret":
			return "The Primary Client Secret, under Auth, beside the Client ID";
		default:
			throw new IllegalArgumentException("LinkedIn issues no " + detail);
		}
	}

	@Override
	protected String describeRedirect() {
		return "Authorized redirect URLs for your app, under Auth of the app in LinkedIn's developer portal";
	}

}

package net.officefloor.authentication.facebook;

import java.util.ArrayList;
import java.util.List;

import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.cloud.cloudformation.ComponentValue;
import net.officefloor.cloud.cloudformation.ComponentValuesContext;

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

	/**
	 * Id of the {@link ComponentValue} for the user pool's own domain, which
	 * Facebook refuses to return people to unless told it.
	 */
	public static final String USER_POOL_DOMAIN_VALUE = "user-pool-domain";

	@Override
	public List<ComponentValue> getValues(ComponentValuesContext context) {
		List<ComponentValue> values = new ArrayList<>(super.getValues(context));
		context.getProperty(ProviderInstaller.DOMAIN_SETTING)
				.ifPresent((domain) -> values.add(new ComponentValue(USER_POOL_DOMAIN_VALUE,
						"App Domains, under App settings, Basic, of the app in Meta for Developers",
						domain + ".auth." + context.getRegion() + ".amazoncognito.com")));
		return values;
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

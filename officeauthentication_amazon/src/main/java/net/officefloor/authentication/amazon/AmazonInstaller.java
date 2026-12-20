package net.officefloor.authentication.amazon;

import java.util.ArrayList;
import java.util.List;

import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.cloud.cloudformation.ComponentValue;
import net.officefloor.cloud.cloudformation.ComponentValuesContext;
import net.officefloor.cloud.cognito.CognitoLoginManagedObjectSource;

/**
 * Installs signing in with Amazon: what the person collects from
 * Amazon's console, and the addresses it asks for.
 *
 * @author Daniel Sagenschneider
 */
public class AmazonInstaller extends ProviderInstaller {

	/**
	 * Id of the {@link ComponentValue} for the user pool's own address, which
	 * Amazon asks for as an allowed origin.
	 */
	public static final String USER_POOL_ADDRESS_VALUE = "user-pool-address";

	@Override
	public List<ComponentValue> getValues(ComponentValuesContext context) {
		List<ComponentValue> values = new ArrayList<>(super.getValues(context));
		context.getProperty(CognitoLoginManagedObjectSource.PROPERTY_DOMAIN)
				.ifPresent((domain) -> values.add(new ComponentValue(USER_POOL_ADDRESS_VALUE,
						"Allowed Origins, under Web Settings of the security profile, in Login with Amazon's console",
						"https://" + domain + ".auth." + context.getRegion() + ".amazoncognito.com")));
		return values;
	}

	/**
	 * Instantiate.
	 */
	public AmazonInstaller() {
		super(new AmazonSignIn());
	}

	@Override
	protected String describeSecret(String detail) {
		switch (detail) {
		case "client_id":
			return "The Client ID, under Web Settings of the security profile, in Login with Amazon's console";
		case "client_secret":
			return "The Client Secret, beside the Client ID";
		default:
			throw new IllegalArgumentException("Amazon issues no " + detail);
		}
	}

	@Override
	protected String describeRedirect() {
		return "Allowed Return URLs, under Web Settings of the security profile, in Login with Amazon's console";
	}

}

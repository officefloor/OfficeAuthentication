package net.officefloor.authentication.apple;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.cloud.cloudformation.ComponentNeed;
import net.officefloor.cloud.cloudformation.ComponentValue;
import net.officefloor.cloud.cloudformation.ComponentValuesContext;
import net.officefloor.cloud.cognito.CognitoLoginManagedObjectSource;
import net.officefloor.cloud.cognito.provider.SignInProvider;

/**
 * Installs signing in with Apple: what the person collects from
 * Apple's console, and the addresses it asks for.
 *
 * @author Daniel Sagenschneider
 */
public class AppleInstaller extends ProviderInstaller {

	/**
	 * Id of the {@link ComponentNeed} for the key file.
	 */
	public static final String KEY_FILE_NEED = "private-key";

	/**
	 * Reads the private key from the key file Apple gives, in PEM form.
	 *
	 * @param file Content of the key file.
	 * @return Private key, in PEM form.
	 * @throws IllegalArgumentException If not a private key, never quoting it.
	 */
	public static String readPrivateKey(byte[] file) throws IllegalArgumentException {
		String key = new String(file, StandardCharsets.UTF_8).replace("\r\n", "\n").strip();
		if (!key.startsWith("-----BEGIN PRIVATE KEY-----") || !key.endsWith("-----END PRIVATE KEY-----")) {
			throw new IllegalArgumentException("Not a key file from Apple. Give the AuthKey .p8 file downloaded as the key was made");
		}
		return key;
	}

	@Override
	public List<ComponentNeed> getNeeds() {
		SignInProvider provider = this.getProvider();
		String keySecret = provider.getSecretName(SignInProvider.PRIVATE_KEY);
		List<ComponentNeed> needs = new ArrayList<>();
		for (ComponentNeed need : super.getNeeds()) {
			if (need.getSecrets().contains(keySecret)) {
				needs.add(ComponentNeed.file(KEY_FILE_NEED,
						"The key file, AuthKey_<Key ID>.p8, downloaded once as the key for Sign in with Apple is made",
						List.of(keySecret), (file) -> Map.of(keySecret, readPrivateKey(file))));
			} else {
				needs.add(need);
			}
		}
		return needs;
	}

	/**
	 * Id of the {@link ComponentValue} for the user pool's own domain, which
	 * Apple asks for.
	 */
	public static final String USER_POOL_DOMAIN_VALUE = "user-pool-domain";

	@Override
	public List<ComponentValue> getValues(ComponentValuesContext context) {
		List<ComponentValue> values = new ArrayList<>(super.getValues(context));
		context.getProperty(CognitoLoginManagedObjectSource.PROPERTY_DOMAIN)
				.ifPresent((domain) -> values.add(new ComponentValue(USER_POOL_DOMAIN_VALUE,
						"Domains and Subdomains, of the Services ID's Sign in with Apple settings in Apple's developer account",
						domain + ".auth." + context.getRegion() + ".amazoncognito.com")));
		return values;
	}

	/**
	 * Instantiate.
	 */
	public AppleInstaller() {
		super(new AppleSignIn());
	}

	@Override
	protected String describeSecret(String detail) {
		switch (detail) {
		case "client_id":
			return "The identifier of the Services ID, such as com.example.shop.signin, under Identifiers in Apple's developer account";
		case "team_id":
			return "The Team ID, under Membership details of Apple's developer account";
		case SignInProvider.PRIVATE_KEY:
			return "The key made for Sign in with Apple, given as its file";
		case "key_id":
			return "The Key ID of the key made for Sign in with Apple, under Keys in Apple's developer account";
		default:
			throw new IllegalArgumentException("Apple issues no " + detail);
		}
	}

	@Override
	protected String describeRedirect() {
		return "Return URLs, of the Services ID's Sign in with Apple settings in Apple's developer account";
	}

}

package net.officefloor.authentication.provider;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import net.officefloor.cloud.cloudformation.ComponentInstallContext;
import net.officefloor.cloud.cloudformation.ComponentInstaller;
import net.officefloor.cloud.cloudformation.ComponentNeed;
import net.officefloor.cloud.cloudformation.ComponentValue;
import net.officefloor.cloud.cloudformation.ComponentValuesContext;
import net.officefloor.cloud.cognito.CognitoLoginManagedObjectSource;
import net.officefloor.cloud.cognito.provider.SignInProvider;

/**
 * <p>
 * {@link ComponentInstaller} of a plug in signing in through a provider, such
 * as Google.
 * <p>
 * It needs the start of the user pool's own sign in address, its
 * <code>domain</code>, and each secret the provider issues, such as its client
 * id and secret, typed by the person, never seen by the AI. It gives the
 * addresses the provider's console asks for, worked out from the application.
 * <p>
 * The <code>domain</code> and <code>callback.url</code> are the base's,
 * shared by every provider, so removing one provider leaves them. The base
 * reads them only while a provider is on the class path.
 *
 * @author Daniel Sagenschneider
 */
public abstract class ProviderInstaller implements ComponentInstaller {

	/**
	 * Id of the {@link ComponentNeed} for the <code>domain</code>.
	 */
	public static final String DOMAIN_NEED = "domain";

	/**
	 * Setting of the user pool's domain, the base's, kept in its own file.
	 */
	public static final String DOMAIN_SETTING = CognitoLoginManagedObjectSource.COMPONENT + "."
			+ CognitoLoginManagedObjectSource.PROPERTY_DOMAIN;

	/**
	 * Setting of where the browser returns after signing in, the base's.
	 */
	public static final String CALLBACK_SETTING = CognitoLoginManagedObjectSource.COMPONENT + "."
			+ CognitoLoginManagedObjectSource.PROPERTY_CALLBACK_URL;

	/**
	 * A user pool's domain, as Cognito allows: lower case letters, digits and
	 * hyphens, not starting or ending with a hyphen, nor naming AWS, Amazon or
	 * Cognito.
	 */
	public static final String DOMAIN_PATTERN = "(?!.*(aws|amazon|cognito))[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";

	/**
	 * Where the browser returns after signing in through a provider, under the
	 * sign in endpoints at <code>/api/auth</code>, as the base's guide places
	 * them.
	 */
	public static final String CALLBACK_PATH = "/api/auth/callback";

	/**
	 * Id of the {@link ComponentValue} for the address the provider returns the
	 * browser to.
	 */
	public static final String REDIRECT_VALUE = "redirect-address";

	/**
	 * Id of the {@link ComponentValue} for the application's own address.
	 */
	public static final String ORIGIN_VALUE = "application-address";

	/**
	 * Obtains the id of the {@link ComponentNeed} for a secret detail.
	 *
	 * @param detail Detail, such as <code>client_id</code>.
	 * @return Id, such as <code>client-id</code>.
	 */
	public static String secretNeedId(String detail) {
		return detail.replace('_', '-');
	}

	/**
	 * Obtains the address the provider returns the browser to, which is the
	 * user pool's own, so its console allows it.
	 *
	 * @param domain Domain of the user pool.
	 * @param region AWS region.
	 * @return Address the provider returns the browser to.
	 */
	public static String redirectAddress(String domain, String region) {
		return "https://" + domain + ".auth." + region + ".amazoncognito.com/oauth2/idpresponse";
	}

	/**
	 * {@link SignInProvider}.
	 */
	private final SignInProvider provider;

	/**
	 * Instantiate.
	 *
	 * @param provider {@link SignInProvider} of the plug in.
	 */
	protected ProviderInstaller(SignInProvider provider) {
		this.provider = provider;
	}

	/**
	 * Obtains the {@link SignInProvider}.
	 *
	 * @return {@link SignInProvider}.
	 */
	public SignInProvider getProvider() {
		return this.provider;
	}

	/**
	 * Describes a secret the provider issues, saying where in the provider's
	 * console the person finds it.
	 *
	 * @param detail Detail, such as <code>client_secret</code>.
	 * @return Description, for the person and the AI.
	 */
	protected abstract String describeSecret(String detail);

	/**
	 * Describes where the address the provider returns the browser to goes in
	 * its console, such as Authorised redirect URIs.
	 *
	 * @return Description, for the person and the AI.
	 */
	protected abstract String describeRedirect();

	/**
	 * Describes where the application's own address goes in the provider's
	 * console, such as Authorised JavaScript origins.
	 *
	 * @return Description, or empty if the console does not ask for it.
	 */
	protected Optional<String> describeOrigin() {
		return Optional.empty();
	}

	/*
	 * ================== ComponentInstaller ======================
	 */

	@Override
	public List<ComponentNeed> getNeeds() {
		List<ComponentNeed> needs = new ArrayList<>();
		needs.add(ComponentNeed.setting(DOMAIN_NEED,
				"The start of the user pool's own sign in address, such as my-shop, shared by every provider."
						+ " Lower case letters, digits and hyphens, not naming AWS, Amazon or Cognito.",
				DOMAIN_SETTING, DOMAIN_PATTERN));
		for (String detail : this.provider.getSecretDetails()) {
			needs.add(ComponentNeed.secret(secretNeedId(detail), this.describeSecret(detail),
					this.provider.getSecretName(detail)));
		}
		return needs;
	}

	@Override
	public void install(ComponentInstallContext context) {
		if (context.getProperty(CALLBACK_SETTING).isEmpty()) {
			context.setProperty(CALLBACK_SETTING, CALLBACK_PATH);
		}
	}

	@Override
	public void remove(ComponentInstallContext context) {
		// The domain and callback are shared by every provider, so are kept
	}

	@Override
	public List<ComponentValue> getValues(ComponentValuesContext context) {
		List<ComponentValue> values = new ArrayList<>();
		context.getProperty(DOMAIN_SETTING)
				.ifPresent((domain) -> values.add(new ComponentValue(REDIRECT_VALUE, this.describeRedirect(),
						redirectAddress(domain, context.getRegion()))));
		Optional<String> origin = this.describeOrigin();
		if (origin.isPresent()) {
			context.getApplicationAddress()
					.ifPresent((address) -> values.add(new ComponentValue(ORIGIN_VALUE, origin.get(), address)));
		}
		return values;
	}

}

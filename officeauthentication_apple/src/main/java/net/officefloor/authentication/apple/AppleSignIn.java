package net.officefloor.authentication.apple;

import java.util.List;
import java.util.Map;

import net.officefloor.cloud.cognito.provider.SignInProvider;
import software.amazon.awssdk.services.cognitoidentityprovider.model.IdentityProviderTypeType;

/**
 * <p>
 * Sign in with Apple. Its users count in Cognito's free allowance.
 * <p>
 * Apple issues a private key in place of an app secret. The secrets are the
 * services id ({@link #CLIENT_ID}), {@link #TEAM_ID}, {@link #KEY_ID} and
 * {@link #PRIVATE_KEY}.
 *
 * @author Daniel Sagenschneider
 */
public class AppleSignIn extends SignInProvider {

	/**
	 * Identifier.
	 */
	public static final String ID = "apple";

	/**
	 * Detail for the Apple developer team id.
	 */
	public static final String TEAM_ID = "team_id";

	/**
	 * Detail for the id of the private key.
	 */
	public static final String KEY_ID = "key_id";

	/**
	 * Instantiate.
	 */
	public AppleSignIn() {
		super(ID, "SignInWithApple", IdentityProviderTypeType.SIGN_IN_WITH_APPLE, "email name");
	}

	@Override
	public List<String> getSecretDetails() {
		return List.of(CLIENT_ID, TEAM_ID, KEY_ID, SignInProvider.PRIVATE_KEY);
	}


	@Override
	public String getLabel() {
		return "Apple";
	}

	@Override
	public Map<String, String> getAttributeMapping() {
		return Map.of("email", "email", "name", "name", "given_name", "firstName", "family_name", "lastName");
	}

}

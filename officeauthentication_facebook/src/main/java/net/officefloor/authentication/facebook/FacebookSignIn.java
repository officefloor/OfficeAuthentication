package net.officefloor.authentication.facebook;

import java.util.Map;

import net.officefloor.cloud.cognito.provider.SignInProvider;
import software.amazon.awssdk.services.cognitoidentityprovider.model.IdentityProviderTypeType;

/**
 * Sign in with Facebook. Its users count in Cognito's free allowance.
 *
 * @author Daniel Sagenschneider
 */
public class FacebookSignIn extends SignInProvider {

	/**
	 * Identifier.
	 */
	public static final String ID = "facebook";

	/**
	 * Instantiate.
	 */
	public FacebookSignIn() {
		super(ID, "Facebook", IdentityProviderTypeType.FACEBOOK, "public_profile,email");
	}

	@Override
	public Map<String, String> getAttributeMapping() {
		return Map.of("email", "email", "name", "name", "given_name", "first_name", "family_name", "last_name");
	}

}

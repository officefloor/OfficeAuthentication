package net.officefloor.authentication.linkedin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;

import net.officefloor.cloud.cognito.provider.OpenIdConnectSignIn;
import net.officefloor.cloud.cognito.provider.SignInProvider;
import net.officefloor.cloud.secrets.Secret;

/**
 * Tests the {@link LinkedInSignIn}.
 *
 * @author Daniel Sagenschneider
 */
public class LinkedInSignInTest {

	@Test
	public void details() {
		Map<String, String> details = new LinkedInSignIn()
				.getProviderDetails((name) -> new Secret(name, "value-of-" + name));
		assertEquals("https://www.linkedin.com/oauth", details.get(OpenIdConnectSignIn.OIDC_ISSUER));
		assertEquals("GET", details.get(OpenIdConnectSignIn.ATTRIBUTES_REQUEST_METHOD));
		assertEquals("openid profile email", details.get(SignInProvider.AUTHORIZE_SCOPES));
		assertEquals("value-of-cognito.provider.linkedin.client_secret", details.get(SignInProvider.CLIENT_SECRET));
	}

	@Test
	public void chargedPerUser() {
		assertTrue(new LinkedInSignIn().isChargedPerUser(), "OpenID Connect has only 50 free a month");
	}

}

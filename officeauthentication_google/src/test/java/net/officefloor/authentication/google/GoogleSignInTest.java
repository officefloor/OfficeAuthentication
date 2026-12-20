package net.officefloor.authentication.google;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.Map;

import org.junit.jupiter.api.Test;

import net.officefloor.cloud.secrets.Secret;

/**
 * Tests the {@link GoogleSignIn}.
 *
 * @author Daniel Sagenschneider
 */
public class GoogleSignInTest {

	@Test
	public void details() {
		assertEquals(Map.of("authorize_scopes", "openid email profile", "client_id",
				"value-of-cognito.provider.google.client_id", "client_secret",
				"value-of-cognito.provider.google.client_secret"),
				new GoogleSignIn().getProviderDetails((name) -> new Secret(name, "value-of-" + name)));
	}

	@Test
	public void inFreeAllowance() {
		assertFalse(new GoogleSignIn().isChargedPerUser());
	}

	@Test
	public void toStringHidesSecrets() {
		assertEquals("SignInProvider[google]", new GoogleSignIn().toString());
	}

}

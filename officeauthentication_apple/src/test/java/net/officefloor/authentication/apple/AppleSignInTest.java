package net.officefloor.authentication.apple;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import net.officefloor.cloud.cloudformation.ComponentNeed;
import net.officefloor.cloud.cloudformation.ComponentValue;
import net.officefloor.cloud.cloudformation.ComponentValuesContext;
import net.officefloor.cloud.cognito.provider.SignInProvider;
import net.officefloor.cloud.secrets.Secret;

/**
 * Tests the {@link AppleSignIn} and its {@link AppleInstaller}.
 *
 * @author Daniel Sagenschneider
 */
public class AppleSignInTest {

	private static final String KEY = "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg\n-----END PRIVATE KEY-----";

	@Test
	public void details() {
		Map<String, String> details = new AppleSignIn()
				.getProviderDetails((name) -> new Secret(name, "value-of-" + name));
		assertEquals("value-of-cognito.provider.apple.private_key", details.get(SignInProvider.PRIVATE_KEY));
		assertEquals("value-of-cognito.provider.apple.team_id", details.get(AppleSignIn.TEAM_ID));
		assertEquals("value-of-cognito.provider.apple.key_id", details.get(AppleSignIn.KEY_ID));
		assertFalse(details.containsKey(SignInProvider.CLIENT_SECRET), "Apple uses a private key");
	}

	@Test
	public void label() {
		assertEquals("Apple", new AppleSignIn().getLabel(), "Not the user pool's SignInWithApple");
	}

	@Test
	public void keyFromFile() {
		ComponentNeed file = new AppleInstaller().getNeeds().stream()
				.filter((need) -> AppleInstaller.KEY_FILE_NEED.equals(need.getId())).findFirst().get();
		assertEquals(ComponentNeed.Kind.FILE, file.getKind());
		assertEquals(Map.of("cognito.provider.apple.private_key", KEY),
				file.readFile(("\r\n" + KEY.replace("\n", "\r\n") + "\r\n").getBytes(StandardCharsets.UTF_8)));
		IllegalArgumentException wrong = assertThrows(IllegalArgumentException.class,
				() -> file.readFile("client-secret-not-a-key".getBytes(StandardCharsets.UTF_8)));
		assertFalse(wrong.getMessage().contains("client-secret-not-a-key"), "Never quotes the file");
		assertTrue(wrong.getMessage().contains(".p8"), wrong.getMessage());
	}

	@Test
	public void needs() {
		assertEquals(List.of("domain", "client-id", "team-id", "key-id", "private-key"),
				new AppleInstaller().getNeeds().stream().map(ComponentNeed::getId).toList());
	}

	@Test
	public void userPoolDomain() {
		List<ComponentValue> values = new AppleInstaller().getValues(new ComponentValuesContext() {

			@Override
			public Optional<String> getProperty(String name) {
				return "cognito.domain".equals(name) ? Optional.of("my-shop") : Optional.empty();
			}

			@Override
			public String getRegion() {
				return "eu-west-2";
			}

			@Override
			public Optional<String> getApplicationAddress() {
				return Optional.empty();
			}
		});
		assertEquals(List.of("redirect-address", "user-pool-domain"), values.stream().map(ComponentValue::getId).toList());
		assertEquals("my-shop.auth.eu-west-2.amazoncognito.com", values.get(1).getValue(), "A domain, not an address");
	}

}

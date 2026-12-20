package net.officefloor.authentication.provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import net.officefloor.cloud.cloudformation.ComponentInstallContext;
import net.officefloor.cloud.cloudformation.ComponentNeed;
import net.officefloor.cloud.cloudformation.ComponentValue;
import net.officefloor.cloud.cloudformation.ComponentValuesContext;
import net.officefloor.cloud.cognito.provider.OpenIdConnectSignIn;

/**
 * Tests the {@link ProviderInstaller}.
 *
 * @author Daniel Sagenschneider
 */
public class ProviderInstallerTest {

	/**
	 * Provider of the test.
	 */
	private static OpenIdConnectSignIn provider() {
		return new OpenIdConnectSignIn("example", "Example", "https://provider.example.com", "openid email");
	}

	/**
	 * Installer as a provider's plug in might be.
	 */
	private static final ProviderInstaller INSTALLER = new ProviderInstaller(provider()) {

		@Override
		protected String describeSecret(String detail) {
			return "The " + detail + " of the OAuth client, in the provider's console";
		}

		@Override
		protected String describeRedirect() {
			return "Authorised redirect URIs, in the provider's console";
		}

		@Override
		protected Optional<String> describeOrigin() {
			return Optional.of("Authorised JavaScript origins, in the provider's console");
		}
	};

	@Test
	public void needs() {
		List<ComponentNeed> needs = INSTALLER.getNeeds();
		assertEquals(List.of("domain", "client-id", "client-secret"), needs.stream().map(ComponentNeed::getId).toList());

		// The domain, as Cognito allows
		ComponentNeed domain = needs.get(0);
		assertEquals(ComponentNeed.Kind.SETTING, domain.getKind());
		assertEquals(Optional.of("cognito.domain"), domain.getProperty());
		assertTrue(domain.isValidSetting("my-shop"));
		assertTrue(domain.isValidSetting("shop2"));
		for (String invalid : List.of("My-Shop", "-shop", "shop-", "my_shop", "aws-shop", "shop-amazon",
				"mycognito", "a".repeat(64))) {
			assertFalse(domain.isValidSetting(invalid), invalid);
		}

		// Each secret the provider issues, saved where the base reads it
		assertEquals(ComponentNeed.Kind.SECRET, needs.get(1).getKind());
		assertEquals(List.of("cognito.provider.example.client_id"), needs.get(1).getSecrets());
		assertEquals(List.of("cognito.provider.example.client_secret"), needs.get(2).getSecrets());
		assertEquals("The client_secret of the OAuth client, in the provider's console", needs.get(2).getDescription());
	}

	@Test
	public void installsCallback() {
		Properties properties = new Properties();
		INSTALLER.install(properties);
		assertEquals(Map.of("cognito.callback.url", "/api/auth/callback"), properties.values);

		// Kept as set, and kept on removing, as shared by every provider
		properties.values.put("cognito.callback.url", "/auth/callback");
		INSTALLER.install(properties);
		INSTALLER.remove(properties);
		assertEquals(Map.of("cognito.callback.url", "/auth/callback"), properties.values);
	}

	@Test
	public void values() {
		assertEquals(List.of(), INSTALLER.getValues(values(Map.of(), null)), "Nothing known yet");

		List<ComponentValue> values = INSTALLER.getValues(values(Map.of("cognito.domain", "my-shop"), null));
		assertEquals(1, values.size());
		assertEquals(ProviderInstaller.REDIRECT_VALUE, values.get(0).getId());
		assertEquals("https://my-shop.auth.ap-southeast-2.amazoncognito.com/oauth2/idpresponse",
				values.get(0).getValue());
		assertEquals("Authorised redirect URIs, in the provider's console", values.get(0).getDescription());

		values = INSTALLER.getValues(values(Map.of("cognito.domain", "my-shop"), "https://shop.example.com"));
		assertEquals(List.of(ProviderInstaller.REDIRECT_VALUE, ProviderInstaller.ORIGIN_VALUE),
				values.stream().map(ComponentValue::getId).toList());
		assertEquals("https://shop.example.com", values.get(1).getValue());
	}

	@Test
	public void noOriginUnlessAsked() {
		ProviderInstaller installer = new ProviderInstaller(provider()) {

			@Override
			protected String describeSecret(String detail) {
				return detail;
			}

			@Override
			protected String describeRedirect() {
				return "Redirect";
			}
		};
		assertEquals(List.of(ProviderInstaller.REDIRECT_VALUE),
				installer.getValues(values(Map.of("cognito.domain", "my-shop"), "https://shop.example.com")).stream()
						.map(ComponentValue::getId).toList());
	}

	@Test
	public void sharedGuide() throws Exception {
		try (InputStream guide = ProviderInstaller.class.getClassLoader()
				.getResourceAsStream("META-INF/officeauthentication/provider.md")) {
			String text = new String(guide.readAllBytes(), StandardCharsets.UTF_8);
			assertTrue(text.contains("GET /api/auth/login/<id>"), text);
			assertTrue(text.contains("privacy policy"), text);
			assertFalse(text.contains("%{"), "Included as is, so names nothing to include");
		}
	}

	private static ComponentValuesContext values(Map<String, String> properties, String address) {
		return new ComponentValuesContext() {

			@Override
			public Optional<String> getProperty(String name) {
				return Optional.ofNullable(properties.get(name));
			}

			@Override
			public String getRegion() {
				return "ap-southeast-2";
			}

			@Override
			public Optional<String> getApplicationAddress() {
				return Optional.ofNullable(address);
			}
		};
	}

	private static class Properties implements ComponentInstallContext {

		private final Map<String, String> values = new HashMap<>();

		@Override
		public String getComponentName() {
			return "example";
		}

		@Override
		public Optional<String> getProperty(String name) {
			return Optional.ofNullable(this.values.get(name));
		}

		@Override
		public void setProperty(String name, String value) {
			this.values.put(name, value);
		}

		@Override
		public void removeProperty(String name) {
			this.values.remove(name);
		}
	}

}

package net.officefloor.authentication.facebook;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import net.officefloor.cloud.cloudformation.ComponentValue;
import net.officefloor.cloud.cloudformation.ComponentValuesContext;

/**
 * Tests the {@link FacebookInstaller}.
 *
 * @author Daniel Sagenschneider
 */
public class FacebookInstallerTest {

	/**
	 * Facebook refuses to return people to a domain it is not told, saying the
	 * domain is not included in the app's domains.
	 */
	@Test
	public void givesTheDomainAsWellAsTheAddress() {
		List<ComponentValue> values = new FacebookInstaller().getValues(new ComponentValuesContext() {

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
		assertEquals("https://my-shop.auth.eu-west-2.amazoncognito.com/oauth2/idpresponse", values.get(0).getValue());
		assertEquals("my-shop.auth.eu-west-2.amazoncognito.com", values.get(1).getValue());
	}

}

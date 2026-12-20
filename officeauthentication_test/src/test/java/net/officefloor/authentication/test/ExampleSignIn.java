package net.officefloor.authentication.test;

import net.officefloor.cloud.cognito.provider.OpenIdConnectSignIn;

/**
 * Provider only for testing the kit itself, as each real provider runs the kit
 * in its own module.
 *
 * @author Daniel Sagenschneider
 */
public class ExampleSignIn extends OpenIdConnectSignIn {

	/**
	 * Identifier.
	 */
	public static final String ID = "example";

	/**
	 * Instantiate.
	 */
	public ExampleSignIn() {
		super(ID, "Example", "https://provider.example.com", "openid email");
		// Its own endpoints, so no address of it is looked up
		this.endpoints("https://provider.example.com/authorize", "https://provider.example.com/token", "https://provider.example.com/userinfo",
				"https://provider.example.com/jwks");
	}

	@Override
	public String getLabel() {
		return "Example Provider";
	}

}

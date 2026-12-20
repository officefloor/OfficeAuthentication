package net.officefloor.authentication.test;

import org.junit.jupiter.api.Test;

import net.officefloor.cloud.cognito.SignInPlugIn;

/**
 * <p>
 * Tests every {@link SignInPlugIn} runs, so each is proven the same way.
 * <p>
 * A plug in's test extends this, giving its {@link SignInPlugIn}, and adds its
 * own tests. A provider's extends {@link ProviderPlugInTest}.
 *
 * @author Daniel Sagenschneider
 */
public abstract class SignInPlugInTest {

	/**
	 * Creates the {@link SignInPlugIn} under test.
	 *
	 * @return {@link SignInPlugIn}.
	 */
	protected abstract SignInPlugIn createPlugIn();

	@Test
	public void foundOnClassPath() {
		SignInPlugInCheck.foundOnClassPath(this.createPlugIn().getClass());
	}

	@Test
	public void validId() {
		SignInPlugInCheck.validId(this.createPlugIn());
	}

	@Test
	public void keepsBaseUserPool() {
		SignInPlugInCheck.keepsBaseUserPool(this.createPlugIn());
	}

	@Test
	public void keepsBaseAppClient() {
		SignInPlugInCheck.keepsBaseAppClient(this.createPlugIn());
	}

	@Test
	public void endpoints() {
		SignInPlugInCheck.endpoints(this.createPlugIn());
	}

	@Test
	public void described() {
		SignInPlugInCheck.described(this.createPlugIn());
	}

}

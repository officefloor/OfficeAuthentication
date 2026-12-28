package net.officefloor.authentication.password;

import java.util.List;

import net.officefloor.cloud.cloudformation.ComponentInstaller;
import net.officefloor.cloud.cloudformation.ComponentNeed;

/**
 * Installs signing in with a password: the two keys of Google's reCAPTCHA the
 * person makes, typed by them, never seen by the AI.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordInstaller implements ComponentInstaller {

	/**
	 * Id of the {@link ComponentNeed} for the site key.
	 */
	public static final String SITE_KEY_NEED = "recaptcha-site-key";

	/**
	 * Id of the {@link ComponentNeed} for the secret key.
	 */
	public static final String SECRET_KEY_NEED = "recaptcha-secret-key";

	/**
	 * Describes the site key.
	 */
	static final String SITE_KEY_DESCRIPTION = "The reCAPTCHA key's ID, also called its site key, under Fraud Defense, Keys, in Google Cloud's console";

	/**
	 * Describes the secret key.
	 */
	static final String SECRET_KEY_DESCRIPTION = "The legacy secret key of the same reCAPTCHA key, under its Integration tab, Use legacy key";

	@Override
	public List<ComponentNeed> getNeeds() {
		return List.of(ComponentNeed.secret(SITE_KEY_NEED, SITE_KEY_DESCRIPTION, Recaptcha.SITE_KEY),
				ComponentNeed.secret(SECRET_KEY_NEED, SECRET_KEY_DESCRIPTION, Recaptcha.SECRET_KEY));
	}

}

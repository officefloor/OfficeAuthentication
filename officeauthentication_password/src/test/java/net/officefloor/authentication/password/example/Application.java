// START SNIPPET: application
package net.officefloor.authentication.password.example;

import net.officefloor.authentication.password.PasswordSignIn;
import net.officefloor.cloud.cognito.CognitoHttpSecurity;
import net.officefloor.cloud.secrets.SecretsManagedObjectSource;
import net.officefloor.compile.spi.office.OfficeArchitect;
import net.officefloor.frame.api.source.ServiceContext;
import net.officefloor.frame.internal.structure.ManagedObjectScope;
import net.officefloor.woof.WoofContext;
import net.officefloor.woof.WoofExtensionService;
import net.officefloor.woof.WoofExtensionServiceFactory;

/**
 * The application's back end, signing people in with a password.
 */
public class Application implements WoofExtensionServiceFactory, WoofExtensionService {

	@Override
	public WoofExtensionService createService(ServiceContext context) throws Throwable {
		return this;
	}

	@Override
	public void extend(WoofContext context) throws Exception {
		OfficeArchitect office = context.getOfficeArchitect();

		// Keeps the secrets sign in needs, such as its app client's
		office.addOfficeManagedObjectSource("SECRETS", SecretsManagedObjectSource.class.getName())
				.addOfficeManagedObject("SECRETS", ManagedObjectScope.THREAD);

		// START SNIPPET: signin
		// Signs people in, with a session held on the server
		CognitoHttpSecurity.addCognitoSecurity("SIGN_IN", context.getHttpSecurityArchitect(), office, (signIn) -> {
			signIn.addProperty(PasswordSignIn.PROPERTY_MFA_ISSUER, "My Application");
		});
		// END SNIPPET: signin

		// The sign in endpoints, under /api/auth
		CognitoHttpSecurity.addLoginEndpoints("/api/auth", context.getWebArchitect(), office);
	}

}
// END SNIPPET: application

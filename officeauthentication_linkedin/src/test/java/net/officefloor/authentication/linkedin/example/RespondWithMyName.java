package net.officefloor.authentication.linkedin.example;

import net.officefloor.cloud.cognito.CognitoClaims;
import net.officefloor.web.ObjectResponse;
import net.officefloor.web.security.HttpAccess;

/**
 * Responds with the signed in person's user name, so the example is an
 * application with an API path, as each is.
 *
 * @author Daniel Sagenschneider
 */
public class RespondWithMyName {

	@HttpAccess // answers 401 unless signed in
	public void respond(CognitoClaims user, ObjectResponse<String> response) {
		response.send(user.getUsername());
	}
}

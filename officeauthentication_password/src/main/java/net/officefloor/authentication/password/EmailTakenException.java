package net.officefloor.authentication.password;

import net.officefloor.cloud.cognito.LoginFailedException;

/**
 * Indicates the email signing up already has an account. Only known once the
 * code emailed is given, so only to the person whose email it is.
 *
 * @author Daniel Sagenschneider
 */
public class EmailTakenException extends LoginFailedException {

	private static final long serialVersionUID = 1L;

	/**
	 * Message.
	 */
	public static final String EMAIL_TAKEN = "There is already an account with that email";

	/**
	 * Instantiate.
	 *
	 * @param cause Cause.
	 */
	public EmailTakenException(Throwable cause) {
		super(EMAIL_TAKEN, cause);
	}

}

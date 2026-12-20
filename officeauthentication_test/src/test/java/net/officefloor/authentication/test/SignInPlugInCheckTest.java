package net.officefloor.authentication.test;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.opentest4j.AssertionFailedError;

import net.officefloor.cloud.cognito.SignInEndpoints;
import net.officefloor.cloud.cognito.SignInPlugIn;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AliasAttributeType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CreateUserPoolClientRequest;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CreateUserPoolRequest;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UsernameAttributeType;

/**
 * Tests the {@link SignInPlugInCheck} catches a plug in breaking each rule.
 *
 * @author Daniel Sagenschneider
 */
public class SignInPlugInCheckTest {

	/**
	 * Endpoints served by {@link Steps}.
	 */
	public static class Steps {

		public void step() {
		}
	}

	private static class TestPlugIn implements SignInPlugIn {

		private final String id;

		private TestPlugIn(String id) {
			this.id = id;
		}

		@Override
		public String getId() {
			return this.id;
		}
	}

	private static void fails(SignInPlugIn plugIn, String message, java.util.function.Consumer<SignInPlugIn> check) {
		AssertionFailedError failure = assertThrows(AssertionFailedError.class, () -> check.accept(plugIn));
		assertTrue(failure.getMessage().contains(message), failure.getMessage());
	}

	private static SignInPlugIn endpoints(java.util.function.Consumer<SignInEndpoints> add) {
		return new TestPlugIn("test") {
			@Override
			public void endpoints(SignInEndpoints endpoints) {
				add.accept(endpoints);
			}
		};
	}

	@Test
	public void notOnClassPath() {
		fails(new TestPlugIn("test"), "must be listed once", (plugIn) -> SignInPlugInCheck.foundOnClassPath(plugIn.getClass()));
	}

	@Test
	public void onClassPath() {
		SignInPlugInCheck.foundOnClassPath(ExampleSignIn.class);
	}

	@Test
	public void invalidId() {
		fails(new TestPlugIn("Sign In"), "Id must be lower case", SignInPlugInCheck::validId);
	}

	@Test
	public void changesFixedUserPool() {
		fails(new TestPlugIn("test") {
			@Override
			public void userPool(CreateUserPoolRequest.Builder request, Function<String, String> settings) {
				request.aliasAttributes(AliasAttributeType.PHONE_NUMBER);
			}
		}, "Fixed once the user pool exists", SignInPlugInCheck::keepsBaseUserPool);
		fails(new TestPlugIn("test") {
			@Override
			public void userPool(CreateUserPoolRequest.Builder request, Function<String, String> settings) {
				request.usernameAttributes(UsernameAttributeType.EMAIL);
			}
		}, "Fixed once the user pool exists", SignInPlugInCheck::keepsBaseUserPool);
	}

	@Test
	public void changesAppClient() {
		fails(new TestPlugIn("test") {
			@Override
			public void appClient(CreateUserPoolClientRequest.Builder request) {
				request.accessTokenValidity(1440);
			}
		}, "Must change only the sign in flows", SignInPlugInCheck::keepsBaseAppClient);
		fails(new TestPlugIn("test") {
			@Override
			public void appClient(CreateUserPoolClientRequest.Builder request) {
				request.explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH);
			}
		}, "Must keep refreshing sessions", SignInPlugInCheck::keepsBaseAppClient);
	}

	@Test
	public void clashesWithBase() {
		fails(endpoints((add) -> add.endpoint("GET", "/me", Steps.class, "step")), "served by the base",
				SignInPlugInCheck::endpoints);
		fails(endpoints((add) -> add.endpoint("GET", "/login/github", Steps.class, "step")), "served by the base",
				SignInPlugInCheck::endpoints);
		SignInPlugInCheck.endpoints(endpoints((add) -> add.endpoint("POST", "/login", Steps.class, "step")));
	}

	@Test
	public void servedTwice() {
		fails(endpoints((add) -> {
			add.endpoint("POST", "/code", Steps.class, "step");
			add.endpoint("POST", "/code", Steps.class, "step");
		}), "served twice", SignInPlugInCheck::endpoints);
	}

	@Test
	public void noStep() {
		fails(endpoints((add) -> add.endpoint("POST", "/code", Steps.class, "missing")), "needs a public method",
				SignInPlugInCheck::endpoints);
	}

	@Test
	public void notUnderBase() {
		fails(endpoints((add) -> add.endpoint("POST", "code", Steps.class, "step")), "must be a path under the base",
				SignInPlugInCheck::endpoints);
	}

	@Test
	public void rateLimitNotServed() {
		fails(endpoints((add) -> {
			add.endpoint("POST", "/code", Steps.class, "step");
			add.rateLimit("Code", 10, "POST", List.of("/other"));
		}), "not served", SignInPlugInCheck::endpoints);
		fails(endpoints((add) -> {
			add.endpoint("POST", "/code", Steps.class, "step");
			add.rateLimit("Code", 5, "POST", List.of("/code"));
		}), "below 10", SignInPlugInCheck::endpoints);
	}

	@Test
	public void seedSignInNotServed() {
		fails(endpoints((add) -> add.seedSignIn("/login")), "not served", SignInPlugInCheck::endpoints);
	}

}

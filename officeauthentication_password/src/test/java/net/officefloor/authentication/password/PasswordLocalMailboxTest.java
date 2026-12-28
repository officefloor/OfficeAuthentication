package net.officefloor.authentication.password;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.extension.RegisterExtension;

import net.officefloor.activity.compose.build.ComposeArchitect;
import net.officefloor.activity.compose.build.ComposeEmployer;
import net.officefloor.cloud.awsemulator.AbstractAwsEmulatorConnectJunit;
import net.officefloor.cloud.awsemulator.AwsEmulatorExtension;
import net.officefloor.cloud.awsemulator.UsesAwsEmulatorTest;
import net.officefloor.cloud.cloudformation.AfterDeploymentContext;
import net.officefloor.cloud.cloudformation.LocalMessage;
import net.officefloor.cloud.cloudformation.LocalStandIn;
import net.officefloor.cloud.cloudformation.LocalStandInType;
import net.officefloor.cloud.cognito.CognitoHttpSecurity;
import net.officefloor.cloud.cognito.test.CognitoExtension;
import net.officefloor.cloud.cognito.test.CognitoLocalMailbox;
import net.officefloor.cloud.dynamodb.test.DynamoDbExtension;
import net.officefloor.cloud.secrets.SecretsManagedObjectSource;
import net.officefloor.cloud.secrets.test.SecretsExtension;
import net.officefloor.compile.spi.office.OfficeArchitect;
import net.officefloor.frame.api.manage.OfficeFloor;
import net.officefloor.frame.internal.structure.ManagedObjectScope;
import net.officefloor.server.http.HttpMethod;
import net.officefloor.server.http.HttpStatus;
import net.officefloor.server.http.mock.MockHttpResponse;
import net.officefloor.server.http.mock.MockHttpServer;
import net.officefloor.web.security.build.HttpSecurityArchitect;
import net.officefloor.web.security.build.HttpSecurityArchitectEmployer;
import net.officefloor.web.compile.WebCompileOfficeFloor;
import software.amazon.awssdk.awscore.client.builder.AwsClientBuilder;
import software.amazon.awssdk.awscore.client.builder.AwsSyncClientBuilder;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AttributeType;
import tools.jackson.databind.ObjectMapper;

/**
 * Tests a person resets a forgotten password while the application runs
 * locally, reading the emailed code in the messages caught.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordLocalMailboxTest {

	private static final String USER = "mailbox-user";

	private static final String PASSWORD = "Local-Passw0rd!";

	private static final String NEW_PASSWORD = "Another-Passw0rd!";

	private static final ObjectMapper mapper = new ObjectMapper();

	@RegisterExtension
	@Order(1)
	static final AwsEmulatorExtension emulator = new AwsEmulatorExtension().adjust(DynamoDbExtension.TABLE_TYPE,
			DynamoDbExtension.capacity(DynamoDbExtension.TEST_CAPACITY_UNITS, DynamoDbExtension.TEST_CAPACITY_UNITS));

	@RegisterExtension
	@Order(2)
	static final SecretsExtension secrets = new SecretsExtension(emulator);

	@RegisterExtension
	@Order(3)
	static final CognitoExtension cognito = new CognitoExtension(emulator, secrets).user(USER, PASSWORD);

	@RegisterExtension
	@Order(4)
	static final RecaptchaExtension recaptcha = new RecaptchaExtension(secrets);

	private static MockHttpServer server;

	private static OfficeFloor officeFloor;

	@BeforeAll
	public static void startServer() throws Exception {
		if (AbstractAwsEmulatorConnectJunit.isSkipAwsEmulator()) {
			return;
		}
		WebCompileOfficeFloor compiler = new WebCompileOfficeFloor();
		compiler.mockHttpServer((mock) -> server = mock);
		compiler.web((context) -> {
			OfficeArchitect office = context.getOfficeArchitect();
			office.addOfficeManagedObjectSource("SECRETS", SecretsManagedObjectSource.class.getName())
					.addOfficeManagedObject("SECRETS", ManagedObjectScope.THREAD);
			ComposeArchitect compose = ComposeEmployer.employComposeArchitect(office, context.getOfficeSourceContext());
			HttpSecurityArchitect security = HttpSecurityArchitectEmployer.employHttpSecurityArchitect(
					context.getWebArchitect(), compose, office, context.getOfficeSourceContext());
			CognitoHttpSecurity.addCognitoSecurity("COGNITO", CognitoHttpSecurity.DEFAULT_SESSIONS_TABLE,
					"https://app.example.com", security, office, cognito::configure);
			CognitoHttpSecurity.addLoginEndpoints("/auth", context.getWebArchitect(), office);
			security.informWebArchitect();
		});
		officeFloor = compiler.compileAndOpenOfficeFloor();
	}

	@AfterAll
	public static void stopServer() throws Exception {
		if (officeFloor != null) {
			officeFloor.close();
		}
	}

	@UsesAwsEmulatorTest
	public void resetsForgottenPasswordFromTheLocalMailbox() throws Exception {

		// Signing in by password, so running locally shows the emails
		LocalStandIn standIn = emulator.getDeployment().getTemplate().getLocalStandIns()
				.get(CognitoLocalMailbox.TYPE);
		assertNotNull(standIn, "Signing in by password stands in for email locally");

		// The person's email address, which the code is sent to
		try (CognitoIdentityProviderClient client = emulator.client(CognitoIdentityProviderClient.builder())) {
			client.adminUpdateUserAttributes((request) -> request.userPoolId(cognito.getUserPoolId()).username(USER)
					.userAttributes(AttributeType.builder().name("email").value("mailbox@example.com").build(),
							AttributeType.builder().name("email_verified").value("true").build()));
		}

		// Started as a local run starts it, catching its messages
		try (LocalStandInType.Started started = standIn.start(null, context())) {
			Supplier<List<LocalMessage>> messages = started.getMessages().get();
			assertTrue(messages.get().isEmpty(), "Empty to start");

			// Forgot the password, so the code is in a message
			assertEquals(HttpStatus.ACCEPTED, post("/auth/password/forgot",
					Map.of("username", USER, "captcha", recaptcha.token())).getStatus());
			LocalMessage message = read(messages);
			assertEquals(LocalMessage.EMAIL, message.kind());
			assertEquals("mailbox@example.com", message.to());
			assertEquals("Reset your password", message.subject());
			assertTrue(message.text().contains("User name: " + USER), "Says who it is for");
			assertTrue(Math.abs(System.currentTimeMillis() - message.sent()) < 60_000, "Sent now");
			Matcher code = Pattern.compile("Code: (\\S+)").matcher(message.text());
			assertTrue(code.find(), "Has the code");

			// Reset with it
			assertEquals(HttpStatus.NO_CONTENT, post("/auth/password/reset",
					Map.of("username", USER, "code", code.group(1), "password", NEW_PASSWORD)).getStatus());
			assertEquals(HttpStatus.OK,
					post("/auth/login", Map.of("username", USER, "password", NEW_PASSWORD)).getStatus());
		}
	}

	/**
	 * Reads the only message, waiting a few seconds for it.
	 */
	private static LocalMessage read(Supplier<List<LocalMessage>> messages) throws Exception {
		for (int attempt = 0; messages.get().isEmpty() && (attempt < 50); attempt++) {
			Thread.sleep(200);
		}
		assertEquals(1, messages.get().size());
		return messages.get().get(0);
	}

	/**
	 * What a local run gives a stand in, from the emulator.
	 */
	private static AfterDeploymentContext context() {
		return new AfterDeploymentContext() {

			@Override
			public String getSetting(String name) {
				return emulator.getDeployment().getSetting(name);
			}

			@Override
			public <B extends AwsClientBuilder<B, C> & AwsSyncClientBuilder<B, C>, C> B configure(B builder) {
				return emulator.configure(builder);
			}

			@Override
			public Optional<URI> getEndpoint() {
				return Optional.of(emulator.getEndpoint());
			}

			@Override
			public String readSecret(String name) {
				throw new UnsupportedOperationException();
			}

			@Override
			public void writeSecret(String name, String value) {
				throw new UnsupportedOperationException();
			}
		};
	}

	private static MockHttpResponse post(String path, Map<String, String> body) throws Exception {
		return server.send(MockHttpServer.mockRequest(path).method(HttpMethod.POST)
				.header("Content-Type", "application/json").entity(mapper.writeValueAsString(body)));
	}

}

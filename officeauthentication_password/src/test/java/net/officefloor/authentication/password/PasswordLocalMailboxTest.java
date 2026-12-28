package net.officefloor.authentication.password;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.extension.RegisterExtension;

import com.sun.net.httpserver.HttpServer;

import net.officefloor.activity.compose.build.ComposeArchitect;
import net.officefloor.activity.compose.build.ComposeEmployer;
import net.officefloor.cloud.awsemulator.AbstractAwsEmulatorConnectJunit;
import net.officefloor.cloud.awsemulator.AwsEmulatorExtension;
import net.officefloor.cloud.awsemulator.UsesAwsEmulatorTest;
import net.officefloor.cloud.cloudformation.AfterDeploymentContext;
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
 * locally, reading the emailed code on the page standing in for email.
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

		// Started as a local run starts it, serving its page
		try (LocalStandInType.Started started = standIn.start(null, context())) {
			HttpServer page = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
			started.getRoutes().forEach(page::createContext);
			page.start();
			try {
				String address = "http://127.0.0.1:" + page.getAddress().getPort() + CognitoLocalMailbox.PATH;
				assertTrue(read(address, false).contains("No email has been sent yet."), "Empty to start");

				// Forgot the password, so the code is on the page
				assertEquals(HttpStatus.ACCEPTED, post("/auth/password/forgot", Map.of("username", USER, "captcha", recaptcha.token())).getStatus());
				String shown = read(address, true);
				assertTrue(shown.contains("To " + USER) && shown.contains("To reset a forgotten password."), shown);
				Matcher code = Pattern.compile("<code>([^<]+)</code>").matcher(shown);
				assertTrue(code.find(), shown);

				// Reset with it
				assertEquals(HttpStatus.NO_CONTENT, post("/auth/password/reset",
						Map.of("username", USER, "code", code.group(1), "password", NEW_PASSWORD)).getStatus());
				assertEquals(HttpStatus.OK, post("/auth/login", Map.of("username", USER, "password", NEW_PASSWORD))
						.getStatus());
			} finally {
				page.stop(0);
			}
		}
	}

	/**
	 * Reads the page, waiting a few seconds for an email when one is expected.
	 */
	private static String read(String address, boolean isEmail) throws Exception {
		HttpClient client = HttpClient.newHttpClient();
		for (int attempt = 0;; attempt++) {
			HttpResponse<String> response = client.send(HttpRequest.newBuilder(URI.create(address)).GET().build(),
					HttpResponse.BodyHandlers.ofString());
			assertEquals(200, response.statusCode());
			if (!isEmail || response.body().contains("<code>") || (attempt >= 50)) {
				return response.body();
			}
			Thread.sleep(200);
		}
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

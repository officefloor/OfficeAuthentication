package net.officefloor.authentication.password;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import net.officefloor.cloud.cognito.CognitoHttpSecurity;
import net.officefloor.cloud.cognito.CognitoLogin;
import net.officefloor.cloud.cognito.CognitoLoginManagedObjectSource;
import net.officefloor.cloud.cognito.CognitoSessionLookupType;
import net.officefloor.cloud.cognito.CognitoSessions;
import net.officefloor.cloud.cognito.CognitoSessionsManagedObjectSource;
import net.officefloor.cloud.cognito.SessionCipher;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import net.officefloor.activity.compose.build.ComposeArchitect;
import net.officefloor.activity.compose.build.ComposeEmployer;
import net.officefloor.cloud.cognito.test.CognitoExtension;
import net.officefloor.cloud.awsemulator.AbstractAwsEmulatorConnectJunit;
import net.officefloor.cloud.awsemulator.AwsEmulatorExtension;
import net.officefloor.cloud.awsemulator.UsesAwsEmulatorTest;
import net.officefloor.cloud.dynamodb.DynamoDbKeyValueStore;
import net.officefloor.cloud.dynamodb.test.DynamoDbExtension;
import net.officefloor.cloud.secrets.Secrets;
import net.officefloor.cloud.secrets.SecretsManagedObjectSource;
import net.officefloor.cloud.secrets.test.SecretsExtension;
import net.officefloor.cloud.store.KeyValueStore;
import net.officefloor.compile.spi.office.OfficeArchitect;
import net.officefloor.compile.test.managedobject.ManagedObjectLoaderUtil;
import net.officefloor.compile.test.managedobject.ManagedObjectTypeBuilder;
import net.officefloor.frame.api.manage.OfficeFloor;
import net.officefloor.frame.internal.structure.ManagedObjectScope;
import net.officefloor.server.http.HttpMethod;
import net.officefloor.server.http.HttpStatus;
import net.officefloor.server.http.ServerHttpConnection;
import net.officefloor.server.http.WritableHttpCookie;
import net.officefloor.server.http.mock.MockHttpRequestBuilder;
import net.officefloor.server.http.mock.MockHttpResponse;
import net.officefloor.server.http.mock.MockHttpServer;
import net.officefloor.web.compile.WebCompileOfficeFloor;
import net.officefloor.web.security.HttpAccess;
import net.officefloor.web.security.build.HttpSecurityArchitect;
import net.officefloor.web.security.build.HttpSecurityArchitectEmployer;
import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Tests signing in with a user name and password, against AWS Emulator.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordLoginTest {

	private static final String ADMIN = "admin-user";

	private static final String PLAIN = "plain-user";

	private static final String PASSWORD = "Local-Passw0rd!";

	private static final String SESSIONS_TABLE = "test_sessions";

	private static final String HOST = "app.example.com";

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
	static final CognitoExtension cognito = new CognitoExtension(emulator, secrets).user(ADMIN, PASSWORD, "admin")
			.user(PLAIN, PASSWORD);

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

			// Secrets, for the app client secret
			office.addOfficeManagedObjectSource("SECRETS", SecretsManagedObjectSource.class.getName())
					.addOfficeManagedObject("SECRETS", ManagedObjectScope.THREAD);

			// Cognito security and the standard sign in endpoints
			ComposeArchitect compose = ComposeEmployer.employComposeArchitect(office, context.getOfficeSourceContext());
			HttpSecurityArchitect security = HttpSecurityArchitectEmployer.employHttpSecurityArchitect(
					context.getWebArchitect(), compose, office, context.getOfficeSourceContext());
			CognitoHttpSecurity.addCognitoSecurity("COGNITO", SESSIONS_TABLE, "https://" + HOST, security,
					office, cognito::configure);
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

	/*
	 * ======================= Sign in endpoints =========================
	 */

	@UsesAwsEmulatorTest
	public void loginSetsSessionCookieOnly() throws Exception {
		MockHttpResponse response = login(ADMIN, PASSWORD);
		assertEquals(HttpStatus.OK, response.getStatus());
		assertEquals("no-store", response.getHeader("Cache-Control").getValue(), "Must not be cached");

		// The user, but no tokens
		String entity = response.getEntity(StandardCharsets.UTF_8);
		JsonNode body = mapper.readTree(entity);
		assertEquals(ADMIN, body.path("username").asString());
		assertEquals("admin", body.path("groups").get(0).asString());
		assertFalse(entity.contains("Token"), "Must not return tokens: " + entity);
		assertFalse(entity.contains("eyJ"), "Must not return tokens: " + entity);

		// Session id in a cookie scripts cannot read
		WritableHttpCookie cookie = response.getCookie(CognitoSessions.SESSION_COOKIE);
		assertNotNull(cookie, "Should set session cookie");
		assertTrue(cookie.getValue().length() >= 43, "Should be a long random id");
		assertTrue(cookie.isHttpOnly(), "Must be HttpOnly");
		assertTrue(cookie.isSecure(), "Must be Secure");
		assertEquals("/", cookie.getPath(), "__Host- cookies must have Path=/");
		assertNull(cookie.getDomain(), "__Host- cookies must not have a Domain");
		assertTrue(CognitoSessions.SESSION_COOKIE.startsWith("__Host-"), "Should be limited to this host");
		assertEquals(CognitoSessions.SESSION_DURATION.getSeconds(), cookie.getMaxAge());
		assertTrue(Arrays.asList(cookie.getExtensions()).contains("SameSite=Strict"), "Must be SameSite=Strict");
	}

	@UsesAwsEmulatorTest
	public void wrongPassword() throws Exception {
		MockHttpResponse response = login(ADMIN, "Wrong-Passw0rd!");
		assertEquals(HttpStatus.UNAUTHORIZED, response.getStatus());
		String body = response.getEntity(StandardCharsets.UTF_8);
		assertEquals(PasswordLogin.INCORRECT_LOGIN, mapper.readTree(body).path("error").asString());
		assertFalse(body.contains("Wrong-Passw0rd!"), "Should not reveal password");
		assertNull(response.getCookie(CognitoSessions.SESSION_COOKIE), "Should not set cookie");
	}

	@UsesAwsEmulatorTest
	public void signUpOffByDefault() throws Exception {
		String body = mapper.writeValueAsString(Map.of("username", "x", "password", PASSWORD, "email", "x@example.com"));
		assertEquals(HttpStatus.NOT_FOUND,
				server.send(post("/auth/signup").header("Content-Type", "application/json").entity(body)).getStatus());
		assertEquals(HttpStatus.NOT_FOUND, server.send(post("/auth/signup/confirm")).getStatus());
	}

	@UsesAwsEmulatorTest
	public void badRequest() {
		assertEquals(HttpStatus.BAD_REQUEST, server.send(post("/auth/login").entity("not json")).getStatus());
		assertEquals(HttpStatus.BAD_REQUEST,
				server.send(post("/auth/login").entity("{\"username\":\"" + ADMIN + "\"}")).getStatus());
	}

	@UsesAwsEmulatorTest
	public void loginFromOtherSiteRefused() throws Exception {
		String body = mapper.writeValueAsString(Map.of("username", ADMIN, "password", PASSWORD));
		MockHttpResponse response = server.send(post("/auth/login").header("Host", HOST)
				.header("Origin", "https://evil.example").header("Content-Type", "application/json").entity(body));
		assertEquals(HttpStatus.FORBIDDEN, response.getStatus());
		assertNull(response.getCookie(CognitoSessions.SESSION_COOKIE), "Should not set cookie");
	}

	@UsesAwsEmulatorTest
	public void loginFromSiblingSiteRefused() throws Exception {
		String body = mapper.writeValueAsString(Map.of("username", ADMIN, "password", PASSWORD));
		assertEquals(HttpStatus.FORBIDDEN, server.send(post("/auth/login").header("Sec-Fetch-Site", "same-site")
				.header("Content-Type", "application/json").entity(body)).getStatus(), "Sibling site refused");
	}

	@UsesAwsEmulatorTest
	public void newLoginReplacesSession() throws Exception {
		String first = sessionId(PLAIN);
		String body = mapper.writeValueAsString(Map.of("username", PLAIN, "password", PASSWORD));
		MockHttpResponse response = server.send(post("/auth/login").header("Content-Type", "application/json")
				.cookie(CognitoSessions.SESSION_COOKIE, first).entity(body));
		String second = response.getCookie(CognitoSessions.SESSION_COOKIE).getValue();
		assertNotEquals(first, second, "Should be a new session id");
		assertEquals(HttpStatus.UNAUTHORIZED, get("/auth/me", first).getStatus(), "Old session should end");
		assertEquals(HttpStatus.OK, get("/auth/me", second).getStatus());
	}

	/*
	 * ======================= Access to functions =========================
	 */

	/*
	 * ======================= Helpers =========================
	 */

	private static MockHttpRequestBuilder post(String path) {
		return MockHttpServer.mockRequest(path).method(HttpMethod.POST);
	}

	private static MockHttpResponse login(String username, String password) throws Exception {
		String body = mapper.writeValueAsString(Map.of("username", username, "password", password));
		return server.send(post("/auth/login").header("Content-Type", "application/json").entity(body));
	}

	private static String sessionId(String username) throws Exception {
		MockHttpResponse response = login(username, PASSWORD);
		assertEquals(HttpStatus.OK, response.getStatus(), "Should sign in: " + response.getEntity(null));
		return response.getCookie(CognitoSessions.SESSION_COOKIE).getValue();
	}

	private static MockHttpResponse get(String path, String sessionId) {
		return server.send(MockHttpServer.mockRequest(path).cookie(CognitoSessions.SESSION_COOKIE, sessionId));
	}

}

package net.officefloor.authentication.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import com.sun.net.httpserver.HttpServer;

import net.officefloor.activity.compose.build.ComposeArchitect;
import net.officefloor.activity.compose.build.ComposeEmployer;
import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.cloud.awsemulator.AbstractAwsEmulatorConnectJunit;
import net.officefloor.cloud.awsemulator.AwsEmulatorExtension;
import net.officefloor.cloud.awsemulator.UsesAwsEmulatorTest;
import net.officefloor.cloud.cloudformation.ComponentNeed;
import net.officefloor.cloud.cloudformation.ComponentValue;
import net.officefloor.cloud.cloudformation.ComponentValuesContext;
import net.officefloor.cloud.cognito.CognitoHttpSecurity;
import net.officefloor.cloud.cognito.CognitoSessions;
import net.officefloor.cloud.cognito.provider.SignInProvider;
import net.officefloor.cloud.cognito.test.LocalHostedLogin;
import net.officefloor.cloud.dynamodb.test.DynamoDbExtension;
import net.officefloor.cloud.secrets.SecretsManagedObjectSource;
import net.officefloor.cloud.secrets.test.SecretsExtension;
import net.officefloor.compile.spi.office.OfficeArchitect;
import net.officefloor.frame.api.manage.OfficeFloor;
import net.officefloor.frame.internal.structure.ManagedObjectScope;
import net.officefloor.server.http.HttpStatus;
import net.officefloor.server.http.mock.MockHttpRequestBuilder;
import net.officefloor.server.http.mock.MockHttpResponse;
import net.officefloor.server.http.mock.MockHttpServer;
import net.officefloor.web.compile.WebCompileOfficeFloor;
import net.officefloor.web.security.build.HttpSecurityArchitect;
import net.officefloor.web.security.build.HttpSecurityArchitectEmployer;
import software.amazon.awssdk.services.cognitoidentityprovider.model.IdentityProviderType;
import tools.jackson.databind.ObjectMapper;

/**
 * <p>
 * Tests every plug in signing in through a provider runs, such as Google's, so
 * each is proven the same way: the checks of every {@link SignInPlugInTest},
 * its {@link ProviderInstaller}, and signing in against AWS Emulator through
 * the stand in for Cognito's hosted sign in and the provider.
 * <p>
 * The test class needs a constructor taking nothing, as its provider is
 * obtained before its tests run.
 *
 * @author Daniel Sagenschneider
 */
public abstract class ProviderPlugInTest extends SignInPlugInTest {

	@RegisterExtension
	@Order(1)
	static final AwsEmulatorExtension emulator = new AwsEmulatorExtension().adjust(DynamoDbExtension.TABLE_TYPE,
			DynamoDbExtension.capacity(DynamoDbExtension.TEST_CAPACITY_UNITS, DynamoDbExtension.TEST_CAPACITY_UNITS));

	@RegisterExtension
	@Order(2)
	static final SecretsExtension secrets = new SecretsExtension(emulator);

	@RegisterExtension
	@Order(3)
	static final ProviderCognito cognito = new ProviderCognito(emulator, secrets);

	private static final ObjectMapper mapper = new ObjectMapper();

	private static MockHttpServer server;

	private static OfficeFloor officeFloor;

	/**
	 * Creates the {@link ProviderInstaller} of the plug in.
	 *
	 * @return {@link ProviderInstaller}.
	 */
	protected abstract ProviderInstaller createInstaller();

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
					"https://app.example.com", security, office, cognito.getCognito()::configure);
			CognitoHttpSecurity.addLoginEndpoints("/auth", context.getWebArchitect(), office);
			security.informWebArchitect();
		});
		officeFloor = compiler.compileAndOpenOfficeFloor();
	}

	@AfterAll
	public static void stopServer() throws Exception {
		try {
			if (officeFloor != null) {
				officeFloor.close();
			}
		} finally {
			officeFloor = null;
			server = null;
		}
	}

	/*
	 * ======================= The provider =========================
	 */

	@Test
	public void givesProvider() {
		SignInProvider provider = this.createPlugIn().getSignInProvider().orElse(null);
		assertNotNull(provider, "A provider's plug in gives its provider");
		assertEquals(provider.getClass(), this.createInstaller().getProvider().getClass(),
				"Installs the plug in's own provider");
		assertFalse(provider.getLabel().isBlank(), "Named for people, as Sign in with " + provider.getName());
	}

	@Test
	public void needsEverySecret() {
		SignInProvider provider = this.createInstaller().getProvider();
		List<ComponentNeed> needs = this.createInstaller().getNeeds();
		assertEquals(ProviderInstaller.DOMAIN_NEED, needs.get(0).getId(), "Needs the user pool's domain first");
		List<String> secrets = needs.stream().flatMap((need) -> need.getSecrets().stream()).toList();
		List<String> expected = provider.getSecretDetails().stream().map(provider::getSecretName).toList();
		assertEquals(Set.copyOf(expected), Set.copyOf(secrets), "Collects each secret the base reads, and only those");
		assertEquals(expected.size(), secrets.size(), "Collects each secret once");
	}

	@Test
	public void givesRedirectAddress() {
		List<ComponentValue> values = this.createInstaller().getValues(new ComponentValuesContext() {

			@Override
			public Optional<String> getProperty(String name) {
				return "cognito.domain".equals(name) ? Optional.of("my-shop") : Optional.empty();
			}

			@Override
			public String getRegion() {
				return "us-east-1";
			}

			@Override
			public Optional<String> getApplicationAddress() {
				return Optional.of("https://shop.example.com");
			}
		});
		ComponentValue redirect = values.stream()
				.filter((value) -> ProviderInstaller.REDIRECT_VALUE.equals(value.getId())).findFirst().orElse(null);
		assertNotNull(redirect, "Gives where the provider returns the browser to");
		assertEquals("https://my-shop.auth.us-east-1.amazoncognito.com/oauth2/idpresponse", redirect.getValue());
	}

	/*
	 * ================== Signing in, on AWS Emulator =====================
	 */

	@UsesAwsEmulatorTest
	public void providerInUserPool() {
		SignInProvider provider = cognito.getProvider();
		IdentityProviderType stored = cognito.getCognito().getClient()
				.describeIdentityProvider((request) -> request.userPoolId(cognito.getCognito().getUserPoolId())
						.providerName(provider.getName()))
				.identityProvider();
		assertEquals(provider.getProviderType(), stored.providerType());
		assertEquals(provider.getAuthorizeScopes(), stored.providerDetails().get(SignInProvider.AUTHORIZE_SCOPES));
		assertTrue(provider.getAttributeMapping().keySet().containsAll(List.of("email", "name")),
				"Gives the person's email and name");
		for (Map.Entry<String, String> mapping : provider.getAttributeMapping().entrySet()) {
			assertEquals(mapping.getValue(), stored.attributeMapping().get(mapping.getKey()), mapping.getKey());
		}
	}

	@UsesAwsEmulatorTest
	public void signsInThroughStandIn() throws Exception {
		SignInProvider provider = cognito.getProvider();

		// Sent to Cognito, naming the provider
		MockHttpResponse start = server.send(MockHttpServer.mockRequest("/auth/login/" + provider.getId()));
		assertEquals(HttpStatus.SEE_OTHER, start.getStatus(), "Should send the browser to sign in");
		String location = start.getHeader("Location").getValue();
		assertEquals(provider.getName(), LocalHostedLogin.queryParameters(location).get("identity_provider"));
		String flowCookie = start.getCookie(CognitoSessions.SIGN_IN_COOKIE).getValue();

		// Returned signed in, as the person chose the user
		URI returned = URI.create(cognito.getCognito().signInAt(location, ProviderCognito.USER));
		MockHttpRequestBuilder callback = MockHttpServer
				.mockRequest(returned.getRawPath() + "?" + returned.getRawQuery())
				.header("Sec-Fetch-Site", "cross-site").cookie(CognitoSessions.SIGN_IN_COOKIE, flowCookie);
		MockHttpResponse response = server.send(callback);
		assertEquals(HttpStatus.OK, response.getStatus());
		assertNotNull(response.getCookie(CognitoSessions.SESSION_COOKIE), "Should be signed in");
		String session = response.getCookie(CognitoSessions.SESSION_COOKIE).getValue();
		MockHttpResponse me = server
				.send(MockHttpServer.mockRequest("/auth/me").cookie(CognitoSessions.SESSION_COOKIE, session));
		assertEquals(HttpStatus.OK, me.getStatus());
		assertEquals(ProviderCognito.USER,
				mapper.readTree(me.getEntity(StandardCharsets.UTF_8)).path("username").asString());
	}

	@UsesAwsEmulatorTest
	public void standInNamesProvider() throws Exception {
		SignInProvider provider = cognito.getProvider();
		HttpServer page = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		page.createContext("/authorize", cognito.getCognito().getSignInPage());
		page.start();
		try {
			HttpResponse<String> response = HttpClient.newHttpClient().send(HttpRequest
					.newBuilder(URI.create("http://127.0.0.1:" + page.getAddress().getPort()
							+ "/authorize?identity_provider=" + provider.getName()))
					.build(), HttpResponse.BodyHandlers.ofString());
			assertEquals(200, response.statusCode());
			assertTrue(response.body().contains("<h1>Sign in with " + provider.getLabel() + "</h1>"),
					response.body());
			assertTrue(response.body().contains("Continue as " + ProviderCognito.USER), "Offers each seed user");
		} finally {
			page.stop(0);
		}
	}

}

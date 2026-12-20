package net.officefloor.authentication.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URL;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.Set;

import net.officefloor.authentication.provider.ProviderInstaller;
import net.officefloor.cloud.cognito.CognitoHttpSecurity;
import net.officefloor.cloud.cognito.CognitoUserPoolSettings;
import net.officefloor.cloud.cognito.SignInEndpoints;
import net.officefloor.cloud.cognito.SignInPlugIn;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CreateUserPoolClientRequest;
import software.amazon.awssdk.services.cognitoidentityprovider.model.CreateUserPoolRequest;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import tools.jackson.databind.ObjectMapper;

/**
 * <p>
 * Checks every {@link SignInPlugIn} must pass, so each is proven the same way.
 * <p>
 * A plug in's tests run them by extending {@link SignInPlugInTest}, or call
 * them directly.
 *
 * @author Daniel Sagenschneider
 */
public final class SignInPlugInCheck {

	/**
	 * Valid id, as it is also a path under <code>/login/</code>.
	 */
	private static final String ID = "[a-z][a-z0-9-]{0,39}";

	/**
	 * Checks the plug in is found on the class path, as being on the class path
	 * is all it takes for the base to use it.
	 *
	 * @param plugInClass Class of the {@link SignInPlugIn}.
	 */
	public static void foundOnClassPath(Class<? extends SignInPlugIn> plugInClass) {
		ClassLoader classLoader = Thread.currentThread().getContextClassLoader();
		int found = 0;
		for (SignInPlugIn plugIn : ServiceLoader.load(SignInPlugIn.class, classLoader)) {
			if (plugIn.getClass() == plugInClass) {
				found++;
			}
		}
		assertEquals(1, found, plugInClass.getName() + " must be listed once in META-INF/services/"
				+ SignInPlugIn.class.getName());
	}

	/**
	 * Checks the plug in's id.
	 *
	 * @param plugIn {@link SignInPlugIn}.
	 */
	public static void validId(SignInPlugIn plugIn) {
		String id = plugIn.getId();
		assertTrue((id != null) && id.matches(ID),
				"Id must be lower case letters, digits and hyphens, starting with a letter, up to 40 long: " + id);
		plugIn.getSignInProvider().ifPresent((provider) -> assertEquals(id, provider.getId(),
				"The provider must have the plug in's id, as it is signed in with at /login/" + id));
	}

	/**
	 * Checks the plug in leaves the user pool's settings fixed once it exists,
	 * so adding or removing it never needs a new user pool, losing its people.
	 *
	 * @param plugIn {@link SignInPlugIn}.
	 */
	public static void keepsBaseUserPool(SignInPlugIn plugIn) {
		CreateUserPoolRequest base = CognitoUserPoolSettings.userPool(CreateUserPoolRequest.builder()).build();
		CreateUserPoolRequest.Builder builder = CognitoUserPoolSettings.userPool(CreateUserPoolRequest.builder());
		plugIn.userPool(builder, (name) -> null);
		CreateUserPoolRequest withPlugIn = builder.build();
		assertEquals(base.userPoolTier(), withPlugIn.userPoolTier(), "Must keep the user pool's tier");
		assertEquals(base.aliasAttributes(), withPlugIn.aliasAttributes(), "Fixed once the user pool exists");
		assertEquals(base.usernameAttributes(), withPlugIn.usernameAttributes(), "Fixed once the user pool exists");
		assertEquals(base.usernameConfiguration(), withPlugIn.usernameConfiguration(),
				"Fixed once the user pool exists");
		assertEquals(base.schema(), withPlugIn.schema(), "Fixed once the user pool exists");
		assertEquals(base.autoVerifiedAttributes(), withPlugIn.autoVerifiedAttributes(),
				"Must keep verifying email");
		assertEquals(base.emailConfiguration(), withPlugIn.emailConfiguration(), "Must keep how email is sent");
	}

	/**
	 * Checks the plug in only adds its own sign in flows to the app client,
	 * keeping the base's secret, token lives and refreshing.
	 *
	 * @param plugIn {@link SignInPlugIn}.
	 */
	public static void keepsBaseAppClient(SignInPlugIn plugIn) {
		CreateUserPoolClientRequest base = CognitoUserPoolSettings.appClient(CreateUserPoolClientRequest.builder())
				.build();
		CreateUserPoolClientRequest.Builder builder = CognitoUserPoolSettings
				.appClient(CreateUserPoolClientRequest.builder());
		plugIn.appClient(builder);
		CreateUserPoolClientRequest withPlugIn = builder.build();
		assertTrue(withPlugIn.explicitAuthFlows().contains(ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH),
				"Must keep refreshing sessions");
		assertEquals(base.toBuilder().explicitAuthFlows(List.of()).build(),
				withPlugIn.toBuilder().explicitAuthFlows(List.of()).build(),
				"Must change only the sign in flows, as the base sets the rest");
	}

	/**
	 * Checks the plug in's endpoints: each a public method of its class, none
	 * served twice nor clashing with the base's, and each path it rate limits
	 * one of its own.
	 *
	 * @param plugIn {@link SignInPlugIn}.
	 */
	public static void endpoints(SignInPlugIn plugIn) {
		Recorder base = new Recorder();
		CognitoHttpSecurity.baseEndpoints(base);
		Recorder plugInEndpoints = new Recorder();
		plugIn.endpoints(plugInEndpoints);
		Set<String> routes = new HashSet<>();
		Set<Class<?>> classes = new HashSet<>();
		for (Recorder.Endpoint endpoint : plugInEndpoints.endpoints) {
			String route = endpoint.method + " " + endpoint.path;
			assertTrue(endpoint.path.matches("(/[a-z0-9{}-]+)+"),
					route + " must be a path under the base, such as /login, in lower case");
			assertTrue(routes.add(route), route + " is served twice");
			for (Recorder.Endpoint shared : base.endpoints) {
				assertFalse(endpoint.method.equals(shared.method) && matches(shared.path, endpoint.path),
						route + " is served by the base for every way of signing in");
			}
			assertTrue(hasStep(endpoint.endpoint, endpoint.step),
					route + " needs a public method " + endpoint.step + " of " + endpoint.endpoint.getName());
			classes.add(endpoint.endpoint);
		}
		assertTrue(classes.size() <= 1, "A plug in's endpoints are served by one class");
		Set<String> rules = new HashSet<>();
		for (Recorder.RateLimit limit : plugInEndpoints.rateLimits) {
			assertTrue(rules.add(limit.name), "Rate limit " + limit.name + " is named twice");
			assertTrue(limit.limit >= 10, "AWS WAF allows no rate limit below 10: " + limit.name);
			for (String path : limit.paths) {
				assertTrue(routes.contains(limit.method + " " + path),
						"Rate limit " + limit.name + " names " + limit.method + " " + path + ", not served");
			}
		}
		for (String path : plugInEndpoints.seedSignIns) {
			assertTrue(routes.contains("POST " + path), "A seed user signs in at POST " + path + ", not served");
		}
	}

	/**
	 * Runs every check.
	 *
	 * @param plugIn {@link SignInPlugIn}.
	 */
	public static void all(SignInPlugIn plugIn) {
		foundOnClassPath(plugIn.getClass());
		validId(plugIn);
		keepsBaseUserPool(plugIn);
		keepsBaseAppClient(plugIn);
		endpoints(plugIn);
	}

	/**
	 * Determines if a path of the base, which may hold a parameter such as
	 * <code>{provider}</code>, serves the path.
	 */
	private static boolean matches(String basePath, String path) {
		String[] baseParts = basePath.split("/");
		String[] parts = path.split("/");
		if (baseParts.length != parts.length) {
			return false;
		}
		for (int i = 0; i < parts.length; i++) {
			if (!baseParts[i].startsWith("{") && !baseParts[i].equals(parts[i])) {
				return false;
			}
		}
		return true;
	}

	private static boolean hasStep(Class<?> endpoint, String step) {
		for (Method method : endpoint.getMethods()) {
			if (method.getName().equals(step) && Modifier.isPublic(method.getModifiers())) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Records what a {@link SignInPlugIn} adds.
	 */
	private static class Recorder implements SignInEndpoints {

		private static record Endpoint(String method, String path, Class<?> endpoint, String step) {
		}

		private static record RateLimit(String name, int limit, String method, List<String> paths) {
		}

		private final List<Endpoint> endpoints = new ArrayList<>();

		private final List<RateLimit> rateLimits = new ArrayList<>();

		private final List<String> seedSignIns = new ArrayList<>();

		@Override
		public String getBasePath() {
			return "/api/auth";
		}

		@Override
		public void endpoint(String method, String path, Class<?> endpoint, String step) {
			if ((method == null) || (path == null) || (endpoint == null) || (step == null)) {
				fail("An endpoint needs its method, path, class and step");
			}
			this.endpoints.add(new Endpoint(method, path, endpoint, step));
		}

		@Override
		public void rateLimit(String name, int limit, String method, List<String> paths) {
			this.rateLimits.add(new RateLimit(name, limit, method, List.copyOf(paths)));
		}

		@Override
		public void seedSignIn(String path) {
			this.seedSignIns.add(path);
		}
	}

	private SignInPlugInCheck() {
	}

	/**
	 * Name of the base, which every sign in plug in requires.
	 */
	public static final String BASE = "cognito";

	/**
	 * Kind of every sign in plug in.
	 */
	public static final String KIND = "sign-in";

	/**
	 * Checks the plug in's description, as its build completed it, says it is a
	 * way of signing in requiring the base, so the catalogue adds the base first.
	 * A provider's names its installer, so the person is asked for its secrets.
	 *
	 * @param plugIn {@link SignInPlugIn}.
	 */
	@SuppressWarnings("unchecked")
	public static void described(SignInPlugIn plugIn) {
		Map<String, Object> description = null;
		try {
			Enumeration<URL> found = Thread.currentThread().getContextClassLoader()
					.getResources("META-INF/officecloud/description.json");
			ObjectMapper mapper = new ObjectMapper();
			while (found.hasMoreElements()) {
				try (InputStream input = found.nextElement().openStream()) {
					Map<String, Object> read = mapper.readValue(input, Map.class);
					if (plugIn.getId().equals(read.get("name"))) {
						description = read;
					}
				}
			}
		} catch (IOException ex) {
			throw new IllegalStateException("Failed to read the descriptions", ex);
		}
		assertNotNull(description, "Describe the plug in as a component named " + plugIn.getId()
				+ ", in META-INF/officecloud/description.json, built by officecloud-maven-plugin");
		assertEquals(KIND, description.get("kind"), "A way of signing in is of kind " + KIND);
		assertTrue(((List<Object>) description.getOrDefault("requires", List.of())).contains(BASE),
				"Requires " + BASE + ", so it is added first");
		if (plugIn.getSignInProvider().isPresent()) {
			assertNotNull(description.get("installer"), "A provider names its installer, so its secrets are asked for");
			Object installer;
			try {
				installer = Class.forName(String.valueOf(description.get("installer")), true,
						Thread.currentThread().getContextClassLoader()).getConstructor().newInstance();
			} catch (Exception ex) {
				throw new AssertionError("Installer " + description.get("installer")
						+ " must be a class of the plug in, with a public constructor taking nothing", ex);
			}
			assertTrue(installer instanceof ProviderInstaller, "A provider's installer extends ProviderInstaller");
			assertEquals(plugIn.getId(), ((ProviderInstaller) installer).getProvider().getId(),
					"The installer is of this provider");
			assertNotNull(description.get("needs"), "Its build writes the installer's needs");
		}
	}

}

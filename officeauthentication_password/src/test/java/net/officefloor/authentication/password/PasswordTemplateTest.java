package net.officefloor.authentication.password;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import net.officefloor.activity.compose.build.ComposeArchitect;
import net.officefloor.activity.compose.build.ComposeEmployer;
import net.officefloor.cloud.cloudformation.AwsDeployment;
import net.officefloor.cloud.cloudformation.CloudFormationTemplate;
import net.officefloor.cloud.cloudformation.SignIn;
import net.officefloor.cloud.cloudformation.WebAcl;
import net.officefloor.cloud.cognito.CognitoHttpSecurity;
import net.officefloor.cloud.cognito.CognitoUserPoolSettings;
import net.officefloor.cloud.cognito.SignInPlugIns;
import net.officefloor.cloud.secrets.SecretsManagedObjectSource;
import net.officefloor.compile.spi.office.OfficeArchitect;
import net.officefloor.frame.internal.structure.ManagedObjectScope;
import net.officefloor.web.compile.WebCompileOfficeFloor;
import net.officefloor.web.security.build.HttpSecurityArchitect;
import net.officefloor.web.security.build.HttpSecurityArchitectEmployer;

/**
 * Tests compiling an application signing in with a password, with no AWS,
 * describes what the password adds to its infrastructure.
 *
 * @author Daniel Sagenschneider
 */
public class PasswordTemplateTest {

	/**
	 * Compiles an application signing in with a password, describing it.
	 */
	private static CloudFormationTemplate describe() throws Exception {
		AwsDeployment previous = AwsDeployment.getCurrent().orElse(null);
		AwsDeployment collect = new AwsDeployment(null, null); // only collect, no AWS
		AwsDeployment.setCurrent(collect);
		SignInPlugIns.setOverride(List.of(new PasswordSignIn()));
		try {
			WebCompileOfficeFloor compiler = new WebCompileOfficeFloor();
			compiler.mockHttpServer((server) -> {
			});
			compiler.web((context) -> {
				OfficeArchitect office = context.getOfficeArchitect();
				office.addOfficeManagedObjectSource("SECRETS", SecretsManagedObjectSource.class.getName())
						.addOfficeManagedObject("SECRETS", ManagedObjectScope.THREAD);
				ComposeArchitect compose = ComposeEmployer.employComposeArchitect(office,
						context.getOfficeSourceContext());
				HttpSecurityArchitect security = HttpSecurityArchitectEmployer.employHttpSecurityArchitect(
						context.getWebArchitect(), compose, office, context.getOfficeSourceContext());
				CognitoHttpSecurity.addCognitoSecurity("COGNITO", "app_sessions", "https://app.example.com", security,
						office, (login) -> {
						});
				CognitoHttpSecurity.addLoginEndpoints("/auth", context.getWebArchitect(), office);
				security.informWebArchitect();
			});
			compiler.compileOfficeFloor();
		} finally {
			AwsDeployment.setCurrent(previous);
			SignInPlugIns.setOverride(null);
		}
		return collect.getTemplate();
	}

	@Test
	public void describesPasswordWhileCompiling() throws Exception {
		CloudFormationTemplate template = describe();

		// Where a seed user signs in, so a local run can sign one in by name
		SignIn signIn = template.getSignIns().get("cognito-login-auth");
		assertEquals("/auth/login", signIn.getPath());

		// An administrator of the live application is made with a user name and password
		net.officefloor.cloud.cloudformation.AdministratorWay way = template.getAdministratorWays()
				.get(PasswordSignIn.ID);
		assertEquals("User name and password", way.getLabel());
		assertEquals(null, way.getSignInPath(), "Typed on the page");
		assertEquals(Map.of(net.officefloor.cloud.cognito.CognitoUsersDeployment.MODE,
				net.officefloor.cloud.cognito.CognitoUsersDeployment.MODE_ADMINISTRATOR), way.getSettings());

		// The user pool's password policy and its app client's flow
		Map<String, CloudFormationTemplate.Resource> resources = template.getResources();
		@SuppressWarnings("unchecked")
		Map<String, Object> policy = (Map<String, Object>) ((Map<String, Object>) resources.get("UserPoolOfficecloud")
				.getProperties().get("Policies")).get("PasswordPolicy");
		assertEquals(CognitoUserPoolSettings.MINIMUM_PASSWORD_LENGTH, policy.get("MinimumLength"));
		assertEquals(false, policy.get("RequireUppercase"), "Length matters, not the kinds of characters");
		assertEquals(Map.of("AllowAdminCreateUserOnly", true),
				resources.get("UserPoolOfficecloud").getProperties().get("AdminCreateUserConfig"), "No self sign up");
		@SuppressWarnings("unchecked")
		List<String> flows = (List<String>) resources.get("UserPoolClientOfficecloud").getProperties()
				.get("ExplicitAuthFlows");
		assertTrue(flows.contains("ALLOW_USER_PASSWORD_AUTH"), String.valueOf(flows));

		// WAF rate rules on the password's endpoints, under the same base path
		WebAcl webAcl = WebAcl.of(template);
		assertEquals(3, webAcl.getRuleCount(), "Leaves 2 of the Free plan's 5 rules");
		String rules = webAcl.getRules().toString();
		assertTrue(rules.contains("Name=SignIn"), rules);
		assertTrue(rules.contains("Limit=" + PasswordSignIn.SIGN_IN_RATE_LIMIT), rules);
		for (String path : new String[] { "/auth/login", "/auth/login/mfa", "/auth/login/password", "/auth/signup",
				"/auth/signup/resend", "/auth/password/forgot", "/auth/signup/confirm", "/auth/password/reset" }) {
			assertTrue(rules.contains("SearchString=" + path + ","), path);
		}
		assertTrue(!rules.contains("/auth/logout"), "Only guessing and email sending are limited");
	}

	/**
	 * reCAPTCHA's keys are asked for, the page may load it, and a local run
	 * stands in for it.
	 */
	@Test
	public void describesRecaptcha() throws Exception {
		CloudFormationTemplate template = describe();
		for (String name : new String[] { Recaptcha.SITE_KEY, Recaptcha.SECRET_KEY }) {
			CloudFormationTemplate.SecretRequirement secret = template.getSecrets().stream()
					.filter((required) -> name.equals(required.getName())).findFirst().orElseThrow();
			assertEquals(CloudFormationTemplate.SecretSource.PROVIDED, secret.getSource(), name);
			assertEquals(CloudFormationTemplate.LocalSecret.TEXT, secret.getLocal(), name);
		}
		assertTrue(new PasswordInstaller().getNeeds().stream().flatMap((need) -> need.getSecrets().stream()).toList()
				.equals(List.of(Recaptcha.SITE_KEY, Recaptcha.SECRET_KEY)), "Each asked for when added");
		String policy = String
				.valueOf(net.officefloor.cloud.cloudformation.ContentSecurityPolicy.of(template).getPolicy());
		assertTrue(policy.contains(
				"script-src 'self' https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/"), policy);
		assertTrue(policy.contains(
				"frame-src 'self' https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/"), policy);
		assertEquals(RecaptchaLocal.TYPE, template.getLocalStandIns().get(RecaptchaLocal.TYPE).getType());
		assertTrue(java.util.ServiceLoader.load(net.officefloor.cloud.cloudformation.LocalStandInType.class).stream()
				.anyMatch((type) -> type.type() == RecaptchaLocal.class), "Found to start it");
	}

}

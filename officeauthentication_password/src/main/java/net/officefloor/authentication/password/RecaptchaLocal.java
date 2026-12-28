package net.officefloor.authentication.password;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import net.officefloor.cloud.cloudformation.AfterDeploymentContext;
import net.officefloor.cloud.cloudformation.FrontDoor;
import net.officefloor.cloud.cloudformation.LocalStandInType;
import tools.jackson.databind.ObjectMapper;

/**
 * <p>
 * Stands in for Google's reCAPTCHA while the application runs locally, so
 * trying and testing it never goes to Google and needs no key. It serves, on
 * the application's own origin, a script giving the page a checkbox the same
 * way Google's does, and the check of its tokens.
 * <p>
 * A test calling the API with no page is given a token by <code>POST</code> to
 * {@link #PATH} followed by <code>token</code>.
 * <p>
 * Never used once deployed to AWS.
 *
 * @author Daniel Sagenschneider
 */
public class RecaptchaLocal implements LocalStandInType {

	/**
	 * Type of the stand in.
	 */
	public static final String TYPE = "recaptcha";

	/**
	 * Path served, on the application's origin.
	 */
	public static final String PATH = "/.local/recaptcha/";

	/**
	 * Script, below the address of the stand in.
	 */
	static final String SCRIPT = "/api.js";

	/**
	 * Check of a token, below the address of the stand in.
	 */
	static final String VERIFY = "/siteverify";

	/**
	 * Gives a token, below the address of the stand in.
	 */
	static final String TOKEN = "/token";

	/**
	 * How long a token may be used for, as Google's.
	 */
	private static final Duration EXPIRY = Duration.ofMinutes(2);

	/**
	 * Largest form accepted.
	 */
	private static final int MAX_FORM_BYTES = 32 * 1024;

	private static final ObjectMapper mapper = new ObjectMapper();

	/**
	 * The checkbox, given by the calls Google's script has that the page uses.
	 */
	private static final String SCRIPT_CONTENT = """
			(() => {
			  const widgets = [];
			  window.grecaptcha = {
			    ready: (callback) => callback(),
			    render: (container, options) => {
			      const label = document.createElement('label');
			      const box = document.createElement('input');
			      box.type = 'checkbox';
			      label.append(box, " I'm not a robot");
			      container.append(label);
			      const widget = { box, token: '' };
			      box.addEventListener('change', async () => {
			        if (!box.checked) {
			          widget.token = '';
			          options['expired-callback']?.();
			          return;
			        }
			        const response = await fetch('%s', { method: 'POST' });
			        widget.token = (await response.json()).token;
			        options.callback?.(widget.token);
			      });
			      return widgets.push(widget) - 1;
			    },
			    getResponse: (id = 0) => widgets[id]?.token ?? '',
			    reset: (id = 0) => {
			      if (widgets[id]) {
			        widgets[id].box.checked = false;
			        widgets[id].token = '';
			      }
			    }
			  };
			})();
			""".formatted(PATH.substring(0, PATH.length() - 1) + TOKEN);

	/**
	 * Obtains the address of the stand in.
	 *
	 * @param origin The application's local origin.
	 * @return Address.
	 */
	static String address(String origin) {
		return origin + PATH.substring(0, PATH.length() - 1);
	}

	/*
	 * =================== LocalStandInType =======================
	 */

	@Override
	public String getType() {
		return TYPE;
	}

	@Override
	public Started start(Map<String, Object> settings, Path seed, AfterDeploymentContext context) throws Exception {
		String origin = context.getSetting(FrontDoor.ORIGIN_SETTING);
		HttpHandler handler = handler(URI.create(origin).getHost());
		return new Started() {

			@Override
			public Map<String, HttpHandler> getRoutes() {
				return Map.of(PATH, handler);
			}

			@Override
			public Map<String, String> getEnvironment() {
				return Map.of(Recaptcha.LOCAL_VARIABLE, address(origin));
			}
		};
	}

	/**
	 * Creates the handler serving the script, tokens and their check.
	 *
	 * @param host Host of the application, which each check answers with.
	 * @return {@link HttpHandler}.
	 */
	static HttpHandler handler(String host) {
		Map<String, Instant> tokens = new ConcurrentHashMap<>();
		SecureRandom random = new SecureRandom();
		String base = PATH.substring(0, PATH.length() - 1);
		return (exchange) -> {
			String request = exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath();
			if (("GET " + base + SCRIPT).equals(request)) {
				send(exchange, 200, "text/javascript; charset=utf-8", SCRIPT_CONTENT);
			} else if (("POST " + base + TOKEN).equals(request)) {
				tokens.values().removeIf((until) -> until.isBefore(Instant.now()));
				byte[] bytes = new byte[24];
				random.nextBytes(bytes);
				String token = "local-" + HexFormat.of().formatHex(bytes);
				tokens.put(token, Instant.now().plus(EXPIRY));
				send(exchange, 200, "application/json", mapper.writeValueAsString(Map.of("token", token)));
			} else if (("POST " + base + VERIFY).equals(request)) {
				Instant until = tokens.remove(readToken(exchange)); // accepted once
				boolean isGood = (until != null) && until.isAfter(Instant.now());
				send(exchange, 200, "application/json",
						mapper.writeValueAsString(isGood ? Map.of("success", true, "hostname", host)
								: Map.of("success", false, "error-codes", new String[] { "timeout-or-duplicate" })));
			} else {
				send(exchange, 404, "text/plain", "Not found");
			}
		};
	}

	private static String readToken(HttpExchange exchange) throws IOException {
		byte[] body;
		try (InputStream input = exchange.getRequestBody()) {
			body = input.readNBytes(MAX_FORM_BYTES);
		}
		for (String pair : new String(body, StandardCharsets.UTF_8).split("&")) {
			if (pair.startsWith("response=")) {
				return URLDecoder.decode(pair.substring("response=".length()), StandardCharsets.UTF_8);
			}
		}
		return "";
	}

	private static void send(HttpExchange exchange, int status, String contentType, String content)
			throws IOException {
		byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Content-Type", contentType);
		exchange.getResponseHeaders().set("Cache-Control", "no-store");
		exchange.sendResponseHeaders(status, bytes.length);
		try (OutputStream output = exchange.getResponseBody()) {
			output.write(bytes);
		}
	}

}

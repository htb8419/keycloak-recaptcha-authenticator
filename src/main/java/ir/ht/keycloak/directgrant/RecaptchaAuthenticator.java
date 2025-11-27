package ir.ht.keycloak.directgrant;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.directgrant.AbstractDirectGrantAuthenticator;
import org.keycloak.broker.provider.util.SimpleHttp;
import org.keycloak.events.EventType;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.services.ServicesLogger;
import org.keycloak.utils.StringUtil;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.ConnectException;
import java.util.List;
import java.util.Optional;

public class RecaptchaAuthenticator extends AbstractDirectGrantAuthenticator {
    private static final String PROVIDER_ID = "recaptcha-authenticator-direct-grant";
    private static final String SERVER_URL = "https://www.google.com/recaptcha/api/siteverify";
    private static final Logger LOGGER = Logger.getLogger(RecaptchaAuthenticator.class);
    private static final String CONFIG_PREFIX = "recaptcha.";
    private static final String SECRET_KEY_PROP = CONFIG_PREFIX + "secretKey";
    private static final String REQUIRED_SCORE_PROP = CONFIG_PREFIX + "requiredScore";
    private static final List<ProviderConfigProperty> properties = ProviderConfigurationBuilder
            .create().property()
            .name(SECRET_KEY_PROP).label("Secret Key")
            .helpText("The reCaptcha Secret Key")
            .type(ProviderConfigProperty.STRING_TYPE).required(true)
            .add().property()
            .name(REQUIRED_SCORE_PROP).label("min required score")
            .helpText("Minimum required score")
            .defaultValue("0.7").required(true)
            .type(ProviderConfigProperty.LIST_TYPE)
            .options(List.of("0.6", "0.7", "0.8", "0.9"))
            .add()
            .build();
    private static final float DEFAULT_REQUIRED_SCORE = 0.7F;
    private static final String INVALID_CAPTCHA_ERROR = "INVALID_CAPTCHA";
    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED};

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        String responseToken = retrieveCaptchaResponse(context);
        if (StringUtil.isBlank(responseToken) ||
            !isValid(context, responseToken)) {
            setFailureAuthentication(context);
            return;
        }
        context.success();
    }

    /**
     * {
     * "success": true,
     * "score": 0.9,
     * "action": "contact_submit",
     * "challenge_ts": "2025-09-07T11:51:22Z",
     * "hostname": "yourdomain.com"
     * }
     */
    boolean isValid(AuthenticationFlowContext context, String responseToken) {
        String secretKey = getSecretKey(context);
        float requiredScore = getRequiredScore(context);
        try (var response = verifyCaptcha(context, secretKey, responseToken)) {
            return getResponseBody(response)
                    .map(captchaResponse -> captchaResponse.getSuccess() &&
                                            captchaResponse.getScore() != null &&
                                            captchaResponse.getScore() >= requiredScore)
                    .orElse(false);
        } catch (InterruptedIOException | ConnectException ex) {
            LOGGER.warn("reCAPTCHA request timed out — allowing login (returning true)", ex);
            return true; // ✅ allow login on timeout
        } catch (Exception ex) {
            LOGGER.error("Failed to validate captcha", ex);
            ServicesLogger.LOGGER.recaptchaFailed(ex);
        }
        return false;
    }

    SimpleHttp.Response verifyCaptcha(AuthenticationFlowContext context, String secretKey, String captchaResponse) throws IOException {
        return SimpleHttp.doPost(SERVER_URL, context.getSession())
                .param("secret", secretKey)
                .param("response", captchaResponse)
                .param("remoteip", context.getConnection().getRemoteAddr())
                .connectTimeoutMillis(10_000)
                .connectionRequestTimeoutMillis(10_000)
                .asResponse();
    }

    public Optional<CaptchaResponse> getResponseBody(SimpleHttp.Response response) throws IOException {
        if (response.getStatus() != 200) {
            LOGGER.warnf("recaptcha response.statusCode = %d", response.getStatus());
            return Optional.empty();
        }
        var captchaResponse = response.asJson(CaptchaResponse.class);
        if (captchaResponse == null) {
            LOGGER.warn("Captcha response was null");
            return Optional.empty();
        }
        if (Boolean.FALSE.equals(captchaResponse.getSuccess())) {
            LOGGER.warnf("reCAPTCHA validation failed: %s", captchaResponse.getErrorCodes());
        }
        LOGGER.debugf("recaptcha response.success= %s", captchaResponse.getSuccess());
        LOGGER.debugf("recaptcha response.score = %f", captchaResponse.getScore());
        return Optional.of(captchaResponse);
    }

    private void setFailureAuthentication(AuthenticationFlowContext context) {
        context.getEvent().user(context.getUser());
        context.getEvent().event(EventType.LOGIN_ERROR);
        context.getEvent().error(INVALID_CAPTCHA_ERROR);
        Response challengeResponse = errorResponse(Response.Status.FORBIDDEN.getStatusCode(),
                INVALID_CAPTCHA_ERROR, "Invalid captcha");
        context.failure(AuthenticationFlowError.ACCESS_DENIED, challengeResponse);
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }


    @Override
    public String getDisplayType() {
        return "reCaptcha Authenticator";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public String getHelpText() {
        return "Usage google's reCaptcha and Validates the captcha supplied as a 'captchaResponse' form parameter in direct grant request";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return properties;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    protected String retrieveCaptchaResponse(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> inputData = context.getHttpRequest().getDecodedFormParameters();
        return inputData.getFirst("captchaResponse");
    }

    private String getSecretKey(AuthenticationFlowContext context) {
        return context.getAuthenticatorConfig().getConfig().get(SECRET_KEY_PROP);
    }

    private float getRequiredScore(AuthenticationFlowContext context) {
        try {
            String score = context.getAuthenticatorConfig().getConfig().get(REQUIRED_SCORE_PROP);
            if (StringUtil.isNotBlank(score)) {
                return Float.parseFloat(score);
            }
        } catch (NumberFormatException ignored) {
        }
        return DEFAULT_REQUIRED_SCORE;
    }
}

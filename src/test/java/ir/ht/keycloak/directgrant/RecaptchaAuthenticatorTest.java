package ir.ht.keycloak.directgrant;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.apache.http.impl.client.CloseableHttpClient;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.broker.provider.util.SimpleHttp;
import org.keycloak.connections.httpclient.HttpClientBuilder;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class RecaptchaAuthenticatorTest {

    private static MockWebServer mockWebServer;
    private RecaptchaAuthenticator authenticator;
    private AuthenticationFlowContext context;

    @BeforeAll
    static void setupServer() throws IOException {
        mockWebServer = new MockWebServer();
        mockWebServer.start();
    }

    @AfterAll
    static void teardownServer() throws IOException {
        mockWebServer.shutdown();
    }

    @BeforeEach
    void setup() {
        authenticator = new RecaptchaAuthenticator() {
            // override برای تغییر آدرس گوگل به mock server
            @Override
            protected SimpleHttp.Response verifyCaptcha(AuthenticationFlowContext context, String secretKey, String captchaResponse) throws IOException {
                String mockUrl = mockWebServer.url("/recaptcha/api/siteverify").toString();
                return org.keycloak.broker.provider.util.SimpleHttp.doPost(mockUrl, context.getSession())
                        .param("secret", secretKey)
                        .param("response", captchaResponse)
                        .asResponse();
            }
        };
        CloseableHttpClient httpClient = new HttpClientBuilder().build();
        context = mock(AuthenticationFlowContext.class);
        when(context.getSession()).thenReturn(mock(KeycloakSession.class));
        when(context.getRealm()).thenReturn(mock(RealmModel.class));
        when(context.getUser()).thenReturn(mock(UserModel.class));
        when(context.getSession().getProvider(HttpClientProvider.class))
                .thenReturn(new HttpClientProvider() {
                    @Override
                    public CloseableHttpClient getHttpClient() {
                        return httpClient;
                    }

                    @Override
                    public int postText(String uri, String text) throws IOException {
                        return 0;
                    }

                    @Override
                    public String getString(String uri) throws IOException {
                        return "";
                    }

                    @Override
                    public InputStream getInputStream(String uri) throws IOException {
                        return null;
                    }

                    @Override
                    public void close() {

                    }
                });

        AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
        configModel.setConfig(Map.of(
                "recaptcha.secretKey", "mock-secret",
                "recaptcha.requiredScore", "0.7"
        ));
        when(context.getAuthenticatorConfig()).thenReturn(configModel);
    }

    @Test
    void testCaptchaSuccess() throws Exception {
        String json = """
                {
                  "success": true,
                  "score": 0.9,
                  "action": "login",
                  "challenge_ts": "2025-10-22T10:00:00Z",
                  "hostname": "localhost"
                }
                """;
        mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(json));

        var response = authenticator.verifyCaptcha(context, "mock-secret", "mock-token");
        Optional<CaptchaResponse> body = authenticator.getResponseBody(response);

        assertTrue(body.isPresent());
        assertTrue(body.get().getSuccess());
        assertEquals(0.9, body.get().getScore());
    }

    @Test
    void testCaptchaFailure_lowScore() throws Exception {
        String json = """
                {
                  "success": true,
                  "score": 0.4
                }
                """;
        mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(json));

        var response = authenticator.verifyCaptcha(context, "mock-secret", "mock-token");
        Optional<CaptchaResponse> body = authenticator.getResponseBody(response);

        assertTrue(body.isPresent());
        assertEquals(0.4, body.get().getScore());
        assertFalse(body.get().getScore() >= 0.7);
    }

    @Test
    void testCaptchaInvalidToken() throws Exception {
        String json = """
                {
                  "success": false,
                  "error-codes": ["invalid-input-response"]
                }
                """;
        mockWebServer.enqueue(new MockResponse().setResponseCode(200).setBody(json));

        var response = authenticator.verifyCaptcha(context, "mock-secret", "bad-token");
        Optional<CaptchaResponse> body = authenticator.getResponseBody(response);

        assertTrue(body.isPresent());
        assertFalse(body.get().getSuccess());
        assertEquals(List.of("invalid-input-response"), body.get().getErrorCodes());
    }

    @Test
    void testCaptchaTimeoutAllowsLogin() throws Exception {
        // شبیه‌سازی timeout (server قطع می‌شود)
        mockWebServer.shutdown();

        boolean result = authenticator.isValid(context, "mock-token");
        assertTrue(result, "Login should be allowed on timeout");

        // دوباره سرور را برای تست‌های بعدی روشن کن
        mockWebServer = new MockWebServer();
        mockWebServer.start();
    }
}

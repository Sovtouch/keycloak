/*
 * Copyright 2026 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.keycloak.authentication.authenticators.util;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.Constants;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

import org.junit.Test;

import static org.junit.Assert.assertEquals;

public class AcrStoreTest {

    private final Map<String, String> authNotes = new HashMap<>();
    private final Map<String, String> clientNotes = new HashMap<>();
    private final AuthenticationSessionModel authSession = (AuthenticationSessionModel) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{AuthenticationSessionModel.class}, (proxy, method, args) -> switch (method.getName()) {
                case "getAuthNote" -> authNotes.get(args[0]);
                case "getClientNote" -> clientNotes.get(args[0]);
                case "setAuthNote" -> authNotes.put((String) args[0], (String) args[1]);
                case "getAuthenticatedUser" -> Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{UserModel.class},
                        (user, userMethod, userArgs) -> "getId".equals(userMethod.getName()) ? "user-id" : null);
                default -> throw new UnsupportedOperationException(method.getName());
            });
    private final AcrStore store = new AcrStore(null, authSession);

    @Test
    public void cookieAuthenticationDoesNotAcquirePolicyFlowLevel() {
        authNotes.put(AuthenticationManager.SSO_AUTH, "user-id");
        completePolicyFlow();
        assertEquals(Constants.NO_LOA, store.getLevelOfAuthenticationFromCurrentAuthentication());
    }

    @Test
    public void cookieAuthenticationPreservesPreviouslyVerifiedLevel() {
        authNotes.put(AuthenticationManager.SSO_AUTH, "user-id");
        store.setLevelAuthenticatedToCurrentRequest(1);
        completePolicyFlow();
        assertEquals(1, store.getLevelOfAuthenticationFromCurrentAuthentication());
    }

    @Test
    public void activeAuthenticationAcquiresPolicyFlowLevel() {
        completePolicyFlow();
        assertEquals(2, store.getLevelOfAuthenticationFromCurrentAuthentication());
    }

    @Test
    public void completingAnotherFlowDoesNotAcquirePolicyFlowLevel() {
        clientNotes.put(Constants.REQUESTED_AUTHENTICATION_FLOW, "another-flow");
        completePolicyFlow();
        assertEquals(Constants.NO_LOA, store.getLevelOfAuthenticationFromCurrentAuthentication());
    }

    private void completePolicyFlow() {
        clientNotes.putIfAbsent(Constants.REQUESTED_AUTHENTICATION_FLOW, "policy-flow");
        clientNotes.put(Constants.AUTHENTICATION_FLOW_LEVEL_OF_AUTHENTICATION, "2");
        AuthenticationFlowModel flow = new AuthenticationFlowModel();
        flow.setAlias("policy-flow");
        store.setAuthFlowLevelAuthenticatedToCurrentRequest(flow);
    }
}

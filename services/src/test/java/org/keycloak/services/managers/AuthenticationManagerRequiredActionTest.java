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
package org.keycloak.services.managers;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import org.keycloak.models.Constants;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RequiredActionProviderModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class AuthenticationManagerRequiredActionTest {
    @Test
    public void unknownActionDoesNotFailAuthentication() {
        assertNoAction(null);
    }

    @Test
    public void disabledActionDoesNotFailAuthentication() {
        RequiredActionProviderModel action = new RequiredActionProviderModel();
        action.setAlias("disabled");
        action.setEnabled(false);
        assertNoAction(action);
    }

    private void assertNoAction(RequiredActionProviderModel action) {
        Map<String, String> notes = new HashMap<>();
        notes.put(Constants.KC_ACTION, action == null ? "missing" : action.getAlias());
        AuthenticationSessionModel authSession = proxy(AuthenticationSessionModel.class, (object, method, args) -> switch (method.getName()) {
            case "getClientNote" -> notes.get(args[0]);
            case "setClientNote" -> notes.put((String) args[0], (String) args[1]);
            case "removeClientNote" -> notes.remove(args[0]);
            case "getRequiredActions" -> Set.of();
            default -> throw new UnsupportedOperationException(method.getName());
        });
        RealmModel realm = proxy(RealmModel.class, (object, method, args) -> action);
        UserModel user = proxy(UserModel.class, (object, method, args) -> Stream.empty());
        assertNull(AuthenticationManager.executionActions(null, authSession, null, null, realm, user, Set.of()));
        assertEquals("error", notes.get(Constants.KC_ACTION_STATUS));
        assertNull(notes.get(Constants.KC_ACTION));
        assertNull(notes.get(Constants.KC_ACTION_EXECUTING));
    }

    private static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }
}

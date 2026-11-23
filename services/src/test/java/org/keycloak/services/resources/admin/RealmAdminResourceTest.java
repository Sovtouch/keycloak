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
package org.keycloak.services.resources.admin;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.keycloak.models.ClientModel;
import org.keycloak.models.GroupModel;
import org.keycloak.models.GroupProvider;
import org.keycloak.models.GroupProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.PartialImportRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.GroupPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.RolePermissionEvaluator;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class RealmAdminResourceTest {

    @Test
    void partialImportValidatesRoleMappingsAndGroupMembership() {
        List<String> calls = new ArrayList<>();
        RoleModel realmRole = proxy(RoleModel.class, Map.of("getName", "realm-role"));
        RoleModel clientRole = proxy(RoleModel.class, Map.of("getName", "realm-admin"));
        ClientModel client = proxy(ClientModel.class, Map.of("getRole", clientRole));
        GroupModel group = proxy(GroupModel.class, Map.of(
                "getName", "admins",
                "getRoleMappingsStream", Stream.empty()));
        AdminPermissionEvaluator auth = proxy(AdminPermissionEvaluator.class, Map.of(
                "roles", recordingProxy(RolePermissionEvaluator.class, calls),
                "groups", recordingProxy(GroupPermissionEvaluator.class, calls)));
        RealmModel realm = proxy(RealmModel.class, Map.of(
                "getRole", realmRole,
                "getClientByClientId", client));
        GroupProvider groupProvider = proxy(GroupProvider.class, Map.of("getGroupByName", group));
        GroupProviderFactory<?> groupProviderFactory = proxy(GroupProviderFactory.class, Map.of());
        KeycloakSessionFactory sessionFactory = proxy(KeycloakSessionFactory.class, Map.of(
                "getProviderFactory", groupProviderFactory));
        KeycloakSession session = proxy(KeycloakSession.class, Map.of(
                "groups", groupProvider,
                "getKeycloakSessionFactory", sessionFactory));

        GroupRepresentation importedGroup = new GroupRepresentation();
        importedGroup.setRealmRoles(List.of("realm-role"));
        importedGroup.setClientRoles(Map.of("realm-management", List.of("realm-admin")));
        UserRepresentation importedUser = new UserRepresentation();
        importedUser.setRealmRoles(List.of("realm-role"));
        importedUser.setClientRoles(Map.of("realm-management", List.of("realm-admin")));
        importedUser.setGroups(List.of("/admins"));
        PartialImportRepresentation importRep = new PartialImportRepresentation();
        importRep.setGroups(List.of(importedGroup));
        importRep.setUsers(List.of(importedUser));

        RealmAdminResource.validatePartialImport(importRep, session, realm, auth);

        assertEquals(2, calls.stream().filter("map:realm-role"::equals).count());
        assertEquals(2, calls.stream().filter("map:realm-admin"::equals).count());
        assertEquals(1, calls.stream().filter("manage-membership:admins"::equals).count());
    }

    private static <T> T recordingProxy(Class<T> type, List<String> calls) {
        InvocationHandler handler = (proxy, method, args) -> {
            Object argument = args[0];
            String name;
            if (argument instanceof RoleModel) {
                name = ((RoleModel) argument).getName();
            } else {
                name = ((GroupModel) argument).getName();
            }
            String prefix = "requireMapRole".equals(method.getName()) ? "map" : "manage-membership";
            calls.add(prefix + ":" + name);
            return null;
        };
        return proxy(type, handler);
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, Map<String, Object> values) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            if (values.containsKey(method.getName())) {
                return values.get(method.getName());
            }
            if (method.getReturnType() == boolean.class) {
                return false;
            }
            return null;
        });
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler);
    }
}

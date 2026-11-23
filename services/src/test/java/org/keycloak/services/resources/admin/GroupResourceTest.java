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

import java.lang.reflect.Proxy;
import java.util.Map;
import java.util.stream.Stream;

import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.ClientModel;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.RoleProvider;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.GroupPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.RolePermissionEvaluator;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GroupResourceTest {
    @Test
    void addChildFiltersRolesFromResponseEntity() {
        RealmModel realm = proxy(RealmModel.class, Map.of(
                "isAdminEventsEnabled", false,
                "getEventsListenersStream", Stream.empty()));
        ClientModel client = proxy(ClientModel.class, Map.of(
                "getId", "realm-management-id",
                "getClientId", "realm-management"));
        RoleModel realmRole = proxy(RoleModel.class, Map.of(
                "getName", "realm-admin",
                "getContainer", realm));
        RoleModel clientRole = proxy(RoleModel.class, Map.of(
                "getName", "realm-admin",
                "getContainer", client));
        GroupModel destination = proxy(GroupModel.class, Map.of(
                "getId", "destination-id",
                "getName", "destination"));
        GroupModel child = proxy(GroupModel.class, Map.of(
                "getId", "child-id",
                "getName", "child",
                "getRoleMappingsStream", Stream.of(realmRole, clientRole)));
        RoleProvider roleProvider = proxy(RoleProvider.class, Map.of(
                "getClientRole", clientRole));
        KeycloakSessionFactory sessionFactory = proxy(KeycloakSessionFactory.class, Map.of(
                "getProviderFactoriesStream", Stream.empty()));
        KeycloakContext context = proxy(KeycloakContext.class, Map.of());
        KeycloakSession session = proxy(KeycloakSession.class, Map.of(
                "roles", roleProvider,
                "getKeycloakSessionFactory", sessionFactory,
                "getContext", context));
        GroupPermissionEvaluator groupPermissions = proxy(GroupPermissionEvaluator.class, Map.of());
        RolePermissionEvaluator rolePermissions = proxy(RolePermissionEvaluator.class, Map.of(
                "canView", false));
        AdminPermissionEvaluator auth = proxy(AdminPermissionEvaluator.class, Map.of(
                "groups", groupPermissions,
                "roles", rolePermissions));

        RealmModel realmWithGroups = proxy(RealmModel.class, Map.of(
                "getGroupById", child,
                "getClientByClientId", client,
                "getRole", realmRole,
                "isAdminEventsEnabled", false,
                "getEventsListenersStream", Stream.empty()));
        GroupResource resource = new GroupResource(realmWithGroups, destination, session, auth,
                new NoopAdminEventBuilder(realmWithGroups, session));
        GroupRepresentation request = new GroupRepresentation();
        request.setId("child-id");
        request.setName("child");

        try (Response response = resource.addChild(request)) {
            assertEquals(Response.Status.NO_CONTENT.getStatusCode(), response.getStatus());
            GroupRepresentation moved = assertInstanceOf(GroupRepresentation.class, response.getEntity());
            assertNotNull(moved.getRealmRoles());
            assertTrue(moved.getRealmRoles().isEmpty());
            assertNotNull(moved.getClientRoles());
            assertTrue(moved.getClientRoles().isEmpty());
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, Map<String, Object> values) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            if (values.containsKey(method.getName())) {
                return values.get(method.getName());
            }
            return switch (method.getName()) {
                case "equals" -> proxy == args[0];
                case "hashCode" -> System.identityHashCode(proxy);
                case "toString" -> type.getSimpleName();
                default -> defaultValue(method.getReturnType());
            };
        });
    }

    private static Object defaultValue(Class<?> type) {
        if (type == boolean.class) {
            return false;
        }
        if (type == Stream.class) {
            return Stream.empty();
        }
        if (type == Map.class) {
            return Map.of();
        }
        return null;
    }

    private static class NoopAdminEventBuilder extends AdminEventBuilder {
        NoopAdminEventBuilder(RealmModel realm, KeycloakSession session) {
            super(realm, null, session, "127.0.0.1", adminEvent());
        }

        private static AdminEvent adminEvent() {
            AdminEvent event = new AdminEvent();
            event.setAuthDetails(new org.keycloak.events.admin.AuthDetails());
            return event;
        }

        @Override
        public AdminEventBuilder resourcePath(UriInfo uriInfo) {
            return this;
        }

        @Override
        public AdminEventBuilder representation(Object value) {
            return this;
        }

        @Override
        public void success() {
        }
    }
}

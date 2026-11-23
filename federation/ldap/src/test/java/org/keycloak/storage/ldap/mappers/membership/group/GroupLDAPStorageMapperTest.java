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
package org.keycloak.storage.ldap.mappers.membership.group;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.GroupModel;
import org.keycloak.models.ModelException;
import org.keycloak.models.RealmModel;
import org.keycloak.storage.ldap.idm.model.LDAPObject;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class GroupLDAPStorageMapperTest {

    @Test
    public void flatMapperDoesNotManageNestedGroupsAtTopLevelPath() {
        GroupLDAPStorageMapper mapper = mapper(false);
        GroupModel parent = group("parent", null);
        GroupModel topLevel = group("admins", null);
        GroupModel nested = group("admins", parent);

        assertTrue(mapper.isGroupInGroupPath(null, topLevel));
        assertFalse(mapper.isGroupInGroupPath(null, nested));
    }

    @Test(expected = ModelException.class)
    public void inheritedMapperRejectsAmbiguousLdapGroupName() {
        GroupLDAPStorageMapper mapper = mapper(true);
        GroupModel parent = group("parent", null);
        GroupModel topLevel = group("admins", null);
        GroupModel nested = group("admins", parent);
        RealmModel realm = proxy(RealmModel.class, Map.of("getGroupsStream", Stream.of(topLevel, nested)));
        LDAPObject ldapGroup = new LDAPObject();
        ldapGroup.setAttribute("cn", Set.of("admins"));

        mapper.findKcGroupByLDAPGroup(realm, null, ldapGroup);
    }

    @Test(expected = ModelException.class)
    public void inheritedMapperDoesNotWriteAmbiguousGroupMembership() {
        GroupLDAPStorageMapper mapper = mapper(true);
        GroupModel parent = group("parent", null);
        GroupModel topLevel = group("admins", null);
        GroupModel nested = group("admins", parent);
        RealmModel realm = proxy(RealmModel.class, Map.of("getGroupsStream", Stream.of(topLevel, nested)));

        mapper.addGroupMappingInLDAP(realm, nested, new LDAPObject());
    }

    private static GroupLDAPStorageMapper mapper(boolean preserveInheritance) {
        ComponentModel model = new ComponentModel();
        model.setConfig(new MultivaluedHashMap<>(Map.of(
                GroupMapperConfig.LDAP_GROUPS_PATH, List.of("/"),
                GroupMapperConfig.PRESERVE_GROUP_INHERITANCE, List.of(Boolean.toString(preserveInheritance)),
                GroupMapperConfig.GROUP_NAME_LDAP_ATTRIBUTE, List.of("cn"))));
        return new GroupLDAPStorageMapper(model, null, null);
    }

    private static GroupModel group(String name, GroupModel parent) {
        Map<String, Object> values = new HashMap<>();
        values.put("getName", name);
        values.put("getParent", parent);
        values.put("getType", GroupModel.Type.REALM);
        return proxy(GroupModel.class, values);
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
}

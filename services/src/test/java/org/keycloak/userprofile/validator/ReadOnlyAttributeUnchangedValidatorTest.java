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
package org.keycloak.userprofile.validator;

import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.keycloak.models.UserModel;
import org.keycloak.userprofile.AttributeContext;
import org.keycloak.userprofile.UserProfileAttributeValidationContext;
import org.keycloak.userprofile.UserProfileContext;
import org.keycloak.validate.ValidatorConfig;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class ReadOnlyAttributeUnchangedValidatorTest {
    @Test
    public void aBlankFirstValueDoesNotPermitAddingAProtectedValue() {
        assertFalse(valid(List.of(), List.of("", "victim-name-id")));
        assertFalse(valid(List.of(), Arrays.asList(null, "victim-name-id")));
    }

    @Test
    public void anUnchangedFirstValueDoesNotPermitAppendingOrRemovingOtherValues() {
        assertFalse(valid(List.of("original"), List.of("original", "injected")));
        assertFalse(valid(List.of("original", "second"), List.of("original")));
        assertFalse(valid(List.of("original", "second"), List.of("original", "changed")));
        assertFalse(valid(List.of("original"), List.of()));
        assertFalse(valid(List.of("original"), List.of("changed")));
    }

    @Test
    public void unchangedMultivaluedAndUnsetAttributesRemainValid() {
        assertTrue(valid(List.of("original", "second"), List.of("original", "second")));
        assertTrue(valid(List.of(), List.of()));
        assertTrue(valid(List.of(), List.of("")));
        assertTrue(valid(List.of(), Arrays.asList(null, " ")));
    }

    @Test
    public void protectedAttributesCannotBeSetWhileCreatingAUser() {
        assertFalse(valid(null, List.of("", "injected")));
        assertFalse(valid(null, List.of("injected")));
        assertTrue(valid(null, List.of()));
        assertTrue(valid(null, List.of("")));
    }

    private boolean valid(List<String> existing, List<String> proposed) {
        UserModel user = existing == null ? null : (UserModel) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{UserModel.class},
                (object, method, args) -> switch (method.getName()) {
                    case "getAttributeStream" -> existing.stream();
                    case "getFirstAttribute" -> UserModel.USERNAME.equals(args[0]) ? "user" : existing.stream().findFirst().orElse(null);
                    default -> throw new UnsupportedOperationException(method.getName());
                });
        AttributeContext attribute = new AttributeContext(UserProfileContext.ACCOUNT, null,
                Map.entry("saml.persistent.name.id.for.*", proposed), user, null, null);
        var context = new UserProfileAttributeValidationContext(attribute);
        new ReadOnlyAttributeUnchangedValidator().validate(proposed, null, context,
                ValidatorConfig.configFromMap(Map.of(ReadOnlyAttributeUnchangedValidator.CFG_PATTERN, Pattern.compile(".*"))));
        return context.isValid();
    }
}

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
package org.keycloak.crypto.def.test;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import org.keycloak.common.VerificationException;
import org.keycloak.crypto.X509CertificateChainValidator;
import org.keycloak.rule.CryptoInitRule;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.ClassRule;
import org.junit.Test;

public class X509CertificateChainValidatorTest {

    private static final String ISSUER = "https://issuer.example.test/tenant";

    @ClassRule
    public static CryptoInitRule cryptoInitRule = new CryptoInitRule();

    @Test
    public void acceptsIssuerWithMatchingUriSan() throws Exception {
        List<String> x5c = certificateWithSan(new GeneralName(GeneralName.uniformResourceIdentifier, ISSUER));

        X509CertificateChainValidator.validateIssuerBinding(x5c, ISSUER);
    }

    @Test
    public void acceptsIssuerWithMatchingDnsSan() throws Exception {
        List<String> x5c = certificateWithSan(new GeneralName(GeneralName.dNSName, "issuer.example.test"));

        X509CertificateChainValidator.validateIssuerBinding(x5c, ISSUER);
    }

    @Test(expected = VerificationException.class)
    public void rejectsIssuerWithDifferentSans() throws Exception {
        List<String> x5c = certificateWithSan(new GeneralName(GeneralName.dNSName, "other.example.test"));

        X509CertificateChainValidator.validateIssuerBinding(x5c, ISSUER);
    }

    @Test(expected = VerificationException.class)
    public void rejectsMissingIssuer() throws Exception {
        List<String> x5c = certificateWithSan(new GeneralName(GeneralName.dNSName, "issuer.example.test"));

        X509CertificateChainValidator.validateIssuerBinding(x5c, null);
    }

    private static List<String> certificateWithSan(GeneralName subjectAlternativeName) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = generator.generateKeyPair();
        X500Name name = new X500Name("CN=Issuer Signing Key");
        Instant now = Instant.now();
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(
                name,
                BigInteger.ONE,
                Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(1, ChronoUnit.DAYS)),
                name,
                SubjectPublicKeyInfo.getInstance(keyPair.getPublic().getEncoded()));
        builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(subjectAlternativeName));
        X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(builder.build(
                new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate())));
        return List.of(Base64.getEncoder().encodeToString(certificate.getEncoded()));
    }
}

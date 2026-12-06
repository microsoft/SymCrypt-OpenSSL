//
// Copyright (c) Microsoft Corporation. Licensed under the MIT license.
//

#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "Failed: %s\n", #expr); goto cleanup; } } while (0)

static int check_secret(EVP_PKEY_CTX *ctx, const unsigned char *ciphertext, size_t ciphertextLen,
                        const unsigned char *secret, size_t secretLen)
{
    unsigned char result[128];
    size_t resultLen = sizeof(result);
    int ok = EVP_PKEY_decapsulate(ctx, result, &resultLen, ciphertext, ciphertextLen) > 0 &&
        resultLen == secretLen && CRYPTO_memcmp(result, secret, secretLen) == 0;
    OPENSSL_cleanse(result, sizeof(result));
    return ok;
}

static int test_kem(const char *algorithm, const char *encapProvider, const char *decapProvider,
                    const char *mode)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *defaultProvider = NULL, *symcryptProvider = NULL;
    EVP_PKEY *privateKey = NULL, *publicKey = NULL;
    EVP_PKEY_CTX *importCtx = NULL, *encapCtx = NULL, *decapCtx = NULL, *copyCtx = NULL;
    OSSL_PARAM *publicParams = NULL;
    unsigned char *ciphertext = NULL, *secret = NULL;
    size_t ciphertextLen = 0, secretLen = 0, ciphertextCapacity = 0, secretCapacity = 0;
    char encapQuery[64], decapQuery[64];
    int duplicateEncap = strcmp(mode, "encap-init") == 0 || strcmp(mode, "encap-query") == 0;
    int duplicateDecap = strcmp(mode, "decap-init") == 0 || strcmp(mode, "decap-used") == 0;
    int ok = 0;

    CHECK(strcmp(algorithm, "ML-KEM-512") == 0 || strcmp(algorithm, "ML-KEM-768") == 0 ||
          strcmp(algorithm, "ML-KEM-1024") == 0 || strcmp(algorithm, "X25519MLKEM768") == 0 ||
          strcmp(algorithm, "SecP256r1MLKEM768") == 0 || strcmp(algorithm, "SecP384r1MLKEM1024") == 0);
    CHECK(strcmp(mode, "plain") == 0 || duplicateEncap || duplicateDecap);
    CHECK(strcmp(encapProvider, "default") == 0 || strcmp(encapProvider, "symcryptprovider") == 0);
    CHECK(strcmp(decapProvider, "default") == 0 || strcmp(decapProvider, "symcryptprovider") == 0);
    snprintf(encapQuery, sizeof(encapQuery), "provider=%s", encapProvider);
    snprintf(decapQuery, sizeof(decapQuery), "provider=%s", decapProvider);
    CHECK((libctx = OSSL_LIB_CTX_new()) != NULL);
    CHECK((defaultProvider = OSSL_PROVIDER_load(libctx, "default")) != NULL);
    CHECK((symcryptProvider = OSSL_PROVIDER_load(libctx, "symcryptprovider")) != NULL);
    CHECK((privateKey = EVP_PKEY_Q_keygen(libctx, decapQuery, algorithm)) != NULL);
    CHECK(strcmp(OSSL_PROVIDER_get0_name(EVP_PKEY_get0_provider(privateKey)), decapProvider) == 0);
    CHECK(EVP_PKEY_todata(privateKey, EVP_PKEY_PUBLIC_KEY, &publicParams) > 0);
    CHECK((importCtx = EVP_PKEY_CTX_new_from_name(libctx, algorithm, encapQuery)) != NULL);
    CHECK(EVP_PKEY_fromdata_init(importCtx) > 0);
    CHECK(EVP_PKEY_fromdata(importCtx, &publicKey, EVP_PKEY_PUBLIC_KEY, publicParams) > 0);
    CHECK(strcmp(OSSL_PROVIDER_get0_name(EVP_PKEY_get0_provider(publicKey)), encapProvider) == 0);
    CHECK((encapCtx = EVP_PKEY_CTX_new_from_pkey(libctx, publicKey, encapQuery)) != NULL);
    CHECK((decapCtx = EVP_PKEY_CTX_new_from_pkey(libctx, privateKey, decapQuery)) != NULL);
    CHECK(EVP_PKEY_encapsulate_init(encapCtx, NULL) > 0);
    CHECK(EVP_PKEY_decapsulate_init(decapCtx, NULL) > 0);

    if (strcmp(mode, "encap-init") == 0)
        CHECK((copyCtx = EVP_PKEY_CTX_dup(encapCtx)) != NULL);
    CHECK(EVP_PKEY_encapsulate(encapCtx, NULL, &ciphertextLen, NULL, &secretLen) > 0);
    if (strcmp(mode, "encap-query") == 0)
        CHECK((copyCtx = EVP_PKEY_CTX_dup(encapCtx)) != NULL);
    ciphertextCapacity = ciphertextLen;
    secretCapacity = secretLen;
    CHECK(secretLen <= 128);
    CHECK((ciphertext = OPENSSL_malloc(ciphertextCapacity)) != NULL);
    CHECK((secret = OPENSSL_malloc(secretCapacity)) != NULL);

    if (duplicateEncap)
    {
        // Use both contexts, then retain only the copy.
        CHECK(EVP_PKEY_encapsulate(encapCtx, ciphertext, &ciphertextLen, secret, &secretLen) > 0);
        CHECK(check_secret(decapCtx, ciphertext, ciphertextLen, secret, secretLen));
        EVP_PKEY_CTX_free(encapCtx);
        encapCtx = copyCtx;
        copyCtx = NULL;
    }

    ciphertextLen = ciphertextCapacity;
    secretLen = secretCapacity;
    CHECK(EVP_PKEY_encapsulate(encapCtx, ciphertext, &ciphertextLen, secret, &secretLen) > 0);
    if (duplicateDecap)
    {
        if (strcmp(mode, "decap-used") == 0)
            CHECK(check_secret(decapCtx, ciphertext, ciphertextLen, secret, secretLen));
        CHECK((copyCtx = EVP_PKEY_CTX_dup(decapCtx)) != NULL);
        CHECK(check_secret(decapCtx, ciphertext, ciphertextLen, secret, secretLen));
        EVP_PKEY_CTX_free(decapCtx);
        decapCtx = copyCtx;
        copyCtx = NULL;
    }
    CHECK(check_secret(decapCtx, ciphertext, ciphertextLen, secret, secretLen));
    ok = 1;

cleanup:
    if (!ok)
        ERR_print_errors_fp(stderr);
    OPENSSL_free(ciphertext);
    OPENSSL_clear_free(secret, secretCapacity);
    OSSL_PARAM_free(publicParams);
    EVP_PKEY_CTX_free(copyCtx);
    EVP_PKEY_CTX_free(decapCtx);
    EVP_PKEY_CTX_free(encapCtx);
    EVP_PKEY_CTX_free(importCtx);
    EVP_PKEY_free(publicKey);
    EVP_PKEY_free(privateKey);
    OSSL_PROVIDER_unload(symcryptProvider);
    OSSL_PROVIDER_unload(defaultProvider);
    OSSL_LIB_CTX_free(libctx);
    return ok;
}

int main(int argc, char **argv)
{
    int ok;
    if (argc != 5)
    {
        fprintf(stderr, "Usage: %s algorithm encap-provider decap-provider "
                        "plain|encap-init|encap-query|decap-init|decap-used\n", argv[0]);
        return 2;
    }
    ok = test_kem(argv[1], argv[2], argv[3], argv[4]);
    printf("%s %s %s %s %s\n", ok ? "PASS" : "FAIL", argv[1], argv[2], argv[3], argv[4]);
    return ok ? 0 : 1;
}

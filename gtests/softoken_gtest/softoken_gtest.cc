#include "cert.h"
#include "certdb.h"
#include "nspr.h"
#include "nss.h"
#include "pk11pub.h"
#include "secmod.h"
#include "secerr.h"

#include "nss_scoped_ptrs.h"
#include "secmodt.h"
#include "secmodti.h"
#include "util.h"

#define GTEST_HAS_RTTI 0
#include "gtest/gtest.h"
#include "databuffer.h"
#include <fstream>
#include <chrono>
#include <sqlite3.h>
using namespace std::chrono;

#include "softoken_dh_vectors.h"

namespace nss_test {
class SoftokenTest : public ::testing::Test {
 protected:
  SoftokenTest() : mNSSDBDir("SoftokenTest.d-") {}
  SoftokenTest(const std::string &prefix) : mNSSDBDir(prefix) {}

  virtual void SetUp() {
    std::string nssInitArg("sql:");
    nssInitArg.append(mNSSDBDir.GetUTF8Path());
    ASSERT_EQ(SECSuccess, NSS_Initialize(nssInitArg.c_str(), "", "", SECMOD_DB,
                                         NSS_INIT_NOROOTINIT));
  }

  virtual void TearDown() {
    ASSERT_EQ(SECSuccess, NSS_Shutdown());
    const std::string &nssDBDirPath = mNSSDBDir.GetPath();
    ASSERT_EQ(0, unlink((nssDBDirPath + "/cert9.db").c_str()));
    ASSERT_EQ(0, unlink((nssDBDirPath + "/key4.db").c_str()));
    ASSERT_EQ(0, unlink((nssDBDirPath + "/pkcs11.txt").c_str()));
  }

  ScopedUniqueDirectory mNSSDBDir;
};

TEST_F(SoftokenTest, CheckDefaultPbkdf2Iterations) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));

  // Open key4.db and check encoded PBE algorithm and iteration count.
  // Compare bytes against the expected values to avoid ASN.1 here.
  std::string key_db = mNSSDBDir.GetPath() + "/key4.db";

  sqlite3 *sql_db = NULL;
  ASSERT_EQ(SQLITE_OK, sqlite3_open(key_db.c_str(), &sql_db));

  char *query_str = sqlite3_mprintf("SELECT item2 FROM metaData;");
  ASSERT_NE(nullptr, query_str);

  sqlite3_stmt *statement = NULL;
  ASSERT_EQ(SQLITE_OK,
            sqlite3_prepare_v2(sql_db, query_str, -1, &statement, NULL));
  ASSERT_EQ(SQLITE_ROW, sqlite3_step(statement));
  unsigned int len = sqlite3_column_bytes(statement, 0);
  const unsigned char *reader = sqlite3_column_text(statement, 0);

  ASSERT_NE(nullptr, reader);
  ASSERT_EQ(133U, len);

  // pkcs5PBES2, pkcs5PBKDF2
  const uint8_t pkcs5_with_pbkdf2[] = {
      0x30, 0x81, 0x82, 0x30, 0x6E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
      0xF7, 0x0D, 0x01, 0x05, 0x0D, 0x30, 0x61, 0x30, 0x42, 0x06, 0x09,
      0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C, 0x30, 0x35};
  EXPECT_EQ(0, memcmp(reader, pkcs5_with_pbkdf2, sizeof(pkcs5_with_pbkdf2)));
  reader += sizeof(pkcs5_with_pbkdf2);

  // Skip over the 32B random salt
  const uint8_t salt_prefix[] = {0x04, 0x20};
  EXPECT_EQ(0, memcmp(reader, salt_prefix, sizeof(salt_prefix)));
  reader += sizeof(salt_prefix) + 0x20;

  // Expect 10000 iterations
  const uint8_t iterations[] = {0x02, 0x02, 0x27, 0x10};
  EXPECT_EQ(0, memcmp(reader, iterations, sizeof(iterations)));
  reader += sizeof(iterations);

  // hmacWithSHA256, aes256-CBC
  const uint8_t oids[] = {0x02, 0x01, 0x20, 0x30, 0x0A, 0x06, 0x08,
                          0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02,
                          0x09, 0x30, 0x1B, 0x06, 0x09, 0x60, 0x86,
                          0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A};
  EXPECT_EQ(0, memcmp(reader, oids, sizeof(oids)));

  EXPECT_EQ(SQLITE_OK, sqlite3_finalize(statement));
  sqlite3_free(query_str);
  sqlite3_close(sql_db);
}

TEST_F(SoftokenTest, ResetSoftokenEmptyPassword) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, nullptr));
  EXPECT_EQ(SECSuccess, PK11_ResetToken(slot.get(), nullptr));
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, nullptr));
}

TEST_F(SoftokenTest, ResetSoftokenNonEmptyPassword) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  EXPECT_EQ(SECSuccess, PK11_ResetToken(slot.get(), nullptr));
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password2"));
}

// Test certificate to use in the CreateObject tests.
static const CK_OBJECT_CLASS cko_nss_trust = CKO_NSS_TRUST;
static const CK_BBOOL ck_false = CK_FALSE;
static const CK_BBOOL ck_true = CK_TRUE;
static const CK_TRUST ckt_nss_must_verify_trust = CKT_NSS_MUST_VERIFY_TRUST;
static const CK_TRUST ckt_nss_trusted_delegator = CKT_NSS_TRUSTED_DELEGATOR;
static const CK_ATTRIBUTE attributes[] = {
    {CKA_CLASS, (void *)&cko_nss_trust, (PRUint32)sizeof(CK_OBJECT_CLASS)},
    {CKA_TOKEN, (void *)&ck_true, (PRUint32)sizeof(CK_BBOOL)},
    {CKA_PRIVATE, (void *)&ck_false, (PRUint32)sizeof(CK_BBOOL)},
    {CKA_MODIFIABLE, (void *)&ck_false, (PRUint32)sizeof(CK_BBOOL)},
    {CKA_LABEL,
     (void *)"Symantec Class 2 Public Primary Certification Authority - G4",
     (PRUint32)61},
    {CKA_CERT_SHA1_HASH,
     (void *)"\147\044\220\056\110\001\260\042\226\100\020\106\264\261\147\054"
             "\251\165\375\053",
     (PRUint32)20},
    {CKA_CERT_MD5_HASH,
     (void *)"\160\325\060\361\332\224\227\324\327\164\337\276\355\150\336\226",
     (PRUint32)16},
    {CKA_ISSUER,
     (void *)"\060\201\224\061\013\060\011\006\003\125\004\006\023\002\125\123"
             "\061\035\060\033\006\003\125\004\012\023\024\123\171\155\141\156"
             "\164\145\143\040\103\157\162\160\157\162\141\164\151\157\156\061"
             "\037\060\035\006\003\125\004\013\023\026\123\171\155\141\156\164"
             "\145\143\040\124\162\165\163\164\040\116\145\164\167\157\162\153"
             "\061\105\060\103\006\003\125\004\003\023\074\123\171\155\141\156"
             "\164\145\143\040\103\154\141\163\163\040\062\040\120\165\142\154"
             "\151\143\040\120\162\151\155\141\162\171\040\103\145\162\164\151"
             "\146\151\143\141\164\151\157\156\040\101\165\164\150\157\162\151"
             "\164\171\040\055\040\107\064",
     (PRUint32)151},
    {CKA_SERIAL_NUMBER,
     (void *)"\002\020\064\027\145\022\100\073\267\126\200\055\200\313\171\125"
             "\246\036",
     (PRUint32)18},
    {CKA_TRUST_SERVER_AUTH, (void *)&ckt_nss_must_verify_trust,
     (PRUint32)sizeof(CK_TRUST)},
    {CKA_TRUST_EMAIL_PROTECTION, (void *)&ckt_nss_trusted_delegator,
     (PRUint32)sizeof(CK_TRUST)},
    {CKA_TRUST_CODE_SIGNING, (void *)&ckt_nss_must_verify_trust,
     (PRUint32)sizeof(CK_TRUST)},
    {CKA_TRUST_STEP_UP_APPROVED, (void *)&ck_false,
     (PRUint32)sizeof(CK_BBOOL)}};

TEST_F(SoftokenTest, GetInvalidAttribute) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  ASSERT_NE(nullptr, obj);
  SECItem out = {siBuffer, nullptr, 0};
  SECStatus rv = PK11_ReadRawAttribute(PK11_TypeGeneric, obj.get(),
                                       CKA_ALLOWED_MECHANISMS, &out);
  EXPECT_EQ(SECFailure, rv);
  // CKR_ATTRIBUTE_TYPE_INVALID maps to SEC_ERROR_BAD_DATA.
  EXPECT_EQ(SEC_ERROR_BAD_DATA, PORT_GetError());
}

TEST_F(SoftokenTest, GetValidAttributes) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  ASSERT_NE(nullptr, obj);

  CK_ATTRIBUTE template_attrs[] = {
      {CKA_LABEL, NULL, 0},
      {CKA_CERT_SHA1_HASH, NULL, 0},
      {CKA_ISSUER, NULL, 0},
  };
  SECStatus rv =
      PK11_ReadRawAttributes(nullptr, PK11_TypeGeneric, obj.get(),
                             template_attrs, PR_ARRAY_SIZE(template_attrs));
  EXPECT_EQ(SECSuccess, rv);
  ASSERT_EQ(attributes[4].ulValueLen, template_attrs[0].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[4].pValue, template_attrs[0].pValue,
                      template_attrs[0].ulValueLen));
  ASSERT_EQ(attributes[5].ulValueLen, template_attrs[1].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[5].pValue, template_attrs[1].pValue,
                      template_attrs[1].ulValueLen));
  ASSERT_EQ(attributes[7].ulValueLen, template_attrs[2].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[7].pValue, template_attrs[2].pValue,
                      template_attrs[2].ulValueLen));
  for (unsigned int i = 0; i < PR_ARRAY_SIZE(template_attrs); i++) {
    PORT_Free(template_attrs[i].pValue);
  }
}

TEST_F(SoftokenTest, GetOnlyInvalidAttributes) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  ASSERT_NE(nullptr, obj);

  // Provide buffers of sufficient size, so that token
  // will write the data. This is annoying, but PK11_GetAttributes
  // won't allocate in the cases below when a single attribute
  // is missing. So, just put them all on the stack.
  unsigned char buf1[100];
  unsigned char buf2[100];
  CK_ATTRIBUTE template_attrs[] = {{0xffffffffUL, buf1, sizeof(buf1)},
                                   {0xfffffffeUL, buf2, sizeof(buf2)}};
  SECStatus rv =
      PK11_ReadRawAttributes(nullptr, PK11_TypeGeneric, obj.get(),
                             template_attrs, PR_ARRAY_SIZE(template_attrs));
  EXPECT_EQ(SECFailure, rv);
  EXPECT_EQ(SEC_ERROR_BAD_DATA, PORT_GetError());

  // MSVC rewards -1UL with a C4146 warning...
  ASSERT_EQ(0UL, template_attrs[0].ulValueLen + 1);
  ASSERT_EQ(0UL, template_attrs[1].ulValueLen + 1);
}

TEST_F(SoftokenTest, GetAttributesInvalidInterspersed1) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  ASSERT_NE(nullptr, obj);

  unsigned char buf1[100];
  unsigned char buf2[100];
  unsigned char buf3[200];
  CK_ATTRIBUTE template_attrs[] = {{0xffffffff, buf1, sizeof(buf1)},
                                   {CKA_CERT_SHA1_HASH, buf2, sizeof(buf2)},
                                   {CKA_ISSUER, buf3, sizeof(buf3)}};
  SECStatus rv =
      PK11_ReadRawAttributes(nullptr, PK11_TypeGeneric, obj.get(),
                             template_attrs, PR_ARRAY_SIZE(template_attrs));
  EXPECT_EQ(SECFailure, rv);
  EXPECT_EQ(SEC_ERROR_BAD_DATA, PORT_GetError());
  ASSERT_EQ(0UL, template_attrs[0].ulValueLen + 1);
  ASSERT_EQ(attributes[5].ulValueLen, template_attrs[1].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[5].pValue, template_attrs[1].pValue,
                      template_attrs[1].ulValueLen));
  ASSERT_EQ(attributes[7].ulValueLen, template_attrs[2].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[7].pValue, template_attrs[2].pValue,
                      template_attrs[2].ulValueLen));
}

TEST_F(SoftokenTest, GetAttributesInvalidInterspersed2) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  ASSERT_NE(nullptr, obj);

  unsigned char buf1[100];
  unsigned char buf2[100];
  unsigned char buf3[100];
  CK_ATTRIBUTE template_attrs[] = {{CKA_LABEL, buf1, sizeof(buf1)},
                                   {CKA_CERT_SHA1_HASH, buf2, sizeof(buf2)},
                                   {0xffffffffUL, buf3, sizeof(buf3)}};
  SECStatus rv =
      PK11_ReadRawAttributes(nullptr, PK11_TypeGeneric, obj.get(),
                             template_attrs, PR_ARRAY_SIZE(template_attrs));
  EXPECT_EQ(SECFailure, rv);
  EXPECT_EQ(SEC_ERROR_BAD_DATA, PORT_GetError());
  ASSERT_EQ(attributes[4].ulValueLen, template_attrs[0].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[4].pValue, template_attrs[0].pValue,
                      template_attrs[0].ulValueLen));
  ASSERT_EQ(attributes[5].ulValueLen, template_attrs[1].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[5].pValue, template_attrs[1].pValue,
                      template_attrs[1].ulValueLen));
  ASSERT_EQ(0UL, template_attrs[2].ulValueLen + 1);
}

TEST_F(SoftokenTest, GetAttributesInvalidInterspersed3) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  ASSERT_NE(nullptr, obj);

  unsigned char buf1[100];
  unsigned char buf2[100];
  unsigned char buf3[100];
  unsigned char buf4[100];
  unsigned char buf5[100];
  unsigned char buf6[200];
  CK_ATTRIBUTE template_attrs[6] = {{CKA_LABEL, buf1, sizeof(buf1)},
                                    {0xffffffffUL, buf2, sizeof(buf2)},
                                    {0xfffffffeUL, buf3, sizeof(buf3)},
                                    {CKA_CERT_SHA1_HASH, buf4, sizeof(buf4)},
                                    {0xfffffffdUL, buf5, sizeof(buf5)},
                                    {CKA_ISSUER, buf6, sizeof(buf6)}};
  SECStatus rv =
      PK11_ReadRawAttributes(nullptr, PK11_TypeGeneric, obj.get(),
                             template_attrs, PR_ARRAY_SIZE(template_attrs));
  EXPECT_EQ(SECFailure, rv);
  EXPECT_EQ(SEC_ERROR_BAD_DATA, PORT_GetError());

  ASSERT_EQ(attributes[4].ulValueLen, template_attrs[0].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[4].pValue, template_attrs[0].pValue,
                      template_attrs[0].ulValueLen));
  ASSERT_EQ(0UL, template_attrs[1].ulValueLen + 1);
  ASSERT_EQ(0UL, template_attrs[2].ulValueLen + 1);
  ASSERT_EQ(attributes[5].ulValueLen, template_attrs[3].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[5].pValue, template_attrs[3].pValue,
                      template_attrs[3].ulValueLen));
  ASSERT_EQ(0UL, template_attrs[4].ulValueLen + 1);
  ASSERT_EQ(attributes[7].ulValueLen, template_attrs[5].ulValueLen);
  EXPECT_EQ(0, memcmp(attributes[7].pValue, template_attrs[5].pValue,
                      template_attrs[5].ulValueLen));
}

TEST_F(SoftokenTest, CreateObjectNonEmptyPassword) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  EXPECT_EQ(SECSuccess, PK11_Logout(slot.get()));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  EXPECT_EQ(nullptr, obj);
}

TEST_F(SoftokenTest, CreateObjectChangePassword) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, nullptr));
  EXPECT_EQ(SECSuccess, PK11_ChangePW(slot.get(), "", "password"));
  EXPECT_EQ(SECSuccess, PK11_Logout(slot.get()));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  EXPECT_EQ(nullptr, obj);
}

// The size limit for a password is 500 characters as defined in pkcs11i.h
TEST_F(SoftokenTest, CreateObjectChangeToBigPassword) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, nullptr));
  EXPECT_EQ(
      SECSuccess,
      PK11_ChangePW(slot.get(), "",
                    "rUIFIFr2bxKnbJbitsfkyqttpk6vCJzlYMNxcxXcaN37gSZKbLk763X7iR"
                    "yeVNWZHQ02lSF69HYjzTyPW3318ZD0DBFMMbALZ8ZPZP73CIo5uIQlaowV"
                    "IbP8eOhRYtGUqoLGlcIFNEYogV8Q3GN58VeBMs0KxrIOvPQ9s8SnYYkqvt"
                    "zzgntmAvCgvk64x6eQf0okHwegd5wi6m0WVJytEepWXkP9J629FSa5kNT8"
                    "FvL3jvslkiImzTNuTvl32fQDXXMSc8vVk5Q3mH7trMZM0VDdwHWYERjHbz"
                    "kGxFgp0VhediHx7p9kkz6H6ac4et9sW4UkTnN7xhYc1Zr17wRSk2heQtcX"
                    "oZJGwuzhiKm8A8wkuVxms6zO56P4JORIk8oaUW6lyNTLo2kWWnTA"));
  EXPECT_EQ(SECSuccess, PK11_Logout(slot.get()));
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  EXPECT_EQ(nullptr, obj);
}

TEST_F(SoftokenTest, CreateObjectChangeToEmptyPassword) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));
  EXPECT_EQ(SECSuccess, PK11_ChangePW(slot.get(), "password", ""));
  // PK11_Logout returnes an error and SEC_ERROR_TOKEN_NOT_LOGGED_IN if the user
  // is not "logged in".
  EXPECT_EQ(SECFailure, PK11_Logout(slot.get()));
  EXPECT_EQ(SEC_ERROR_TOKEN_NOT_LOGGED_IN, PORT_GetError());
  ScopedPK11GenericObject obj(PK11_CreateGenericObject(
      slot.get(), attributes, PR_ARRAY_SIZE(attributes), true));
  // Because there's no password we can't logout and the operation should have
  // succeeded.
  EXPECT_NE(nullptr, obj);
}

// We should be able to read CRLF, LF and CR.
// During the Initialization of the NSS Database, is called a function to load
// PKCS11 modules defined in pkcs11.txt. This file is read to get the
// specifications, parse them and load the modules. Here we are ensuring that
// the parsing will work correctly, independent of the breaking line format of
// pkcs11.txt file, which could vary depending where it was created.
// If the parsing is not well interpreted, the database cannot initialize.
TEST_F(SoftokenTest, CreateObjectReadBreakLine) {
  const std::string path = mNSSDBDir.GetPath();
  const std::string dbname_in = path + "/pkcs11.txt";
  const std::string dbname_out_cr = path + "/pkcs11_cr.txt";
  const std::string dbname_out_crlf = path + "/pkcs11_crlf.txt";
  const std::string dbname_out_lf = path + "/pkcs11_lf.txt";

  std::ifstream in(dbname_in);
  ASSERT_TRUE(in);
  std::ofstream out_cr(dbname_out_cr);
  ASSERT_TRUE(out_cr);
  std::ofstream out_crlf(dbname_out_crlf);
  ASSERT_TRUE(out_crlf);
  std::ofstream out_lf(dbname_out_lf);
  ASSERT_TRUE(out_lf);

  // Database should be correctly initialized by Setup()
  ASSERT_TRUE(NSS_IsInitialized());
  ASSERT_EQ(SECSuccess, NSS_Shutdown());

  // Prepare the file formats with CR, CRLF and LF
  for (std::string line; getline(in, line);) {
    out_cr << line << "\r";
    out_crlf << line << "\r\n";
    out_lf << line << "\n";
  }
  in.close();
  out_cr.close();
  out_crlf.close();
  out_lf.close();

  // Change the pkcs11.txt to CR format.
  ASSERT_TRUE(!remove(dbname_in.c_str()));
  ASSERT_TRUE(!rename(dbname_out_cr.c_str(), dbname_in.c_str()));

  // Try to initialize with CR format.
  std::string nssInitArg("sql:");
  nssInitArg.append(mNSSDBDir.GetUTF8Path());
  ASSERT_EQ(SECSuccess, NSS_Initialize(nssInitArg.c_str(), "", "", SECMOD_DB,
                                       NSS_INIT_NOROOTINIT));
  ASSERT_TRUE(NSS_IsInitialized());
  ASSERT_EQ(SECSuccess, NSS_Shutdown());

  // Change the pkcs11.txt to CRLF format.
  ASSERT_TRUE(!remove(dbname_in.c_str()));
  ASSERT_TRUE(!rename(dbname_out_crlf.c_str(), dbname_in.c_str()));

  // Try to initialize with CRLF format.
  ASSERT_EQ(SECSuccess, NSS_Initialize(nssInitArg.c_str(), "", "", SECMOD_DB,
                                       NSS_INIT_NOROOTINIT));
  ASSERT_TRUE(NSS_IsInitialized());
  ASSERT_EQ(SECSuccess, NSS_Shutdown());

  // Change the pkcs11.txt to LF format.
  ASSERT_TRUE(!remove(dbname_in.c_str()));
  ASSERT_TRUE(!rename(dbname_out_lf.c_str(), dbname_in.c_str()));

  // Try to initialize with LF format.
  ASSERT_EQ(SECSuccess, NSS_Initialize(nssInitArg.c_str(), "", "", SECMOD_DB,
                                       NSS_INIT_NOROOTINIT));
  ASSERT_TRUE(NSS_IsInitialized());
}

// Key IDs used for CreateKeyUnique test below
static unsigned char keyID1[16] = {0xF8, 0x00, 0x00, 0x00, 0x00, 0x00,
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                   0x00, 0x00, 0x00, 0x01};
static SECItem keyID1Item = {SECItemType::siBuffer, keyID1, sizeof(keyID1)};
static unsigned char keyID2[16] = {0xF8, 0x00, 0x00, 0x00, 0x00, 0x00,
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                   0x00, 0x00, 0x00, 0x02};
static SECItem keyID2Item = {SECItemType::siBuffer, keyID2, sizeof(keyID2)};

// Test that new keys added to the database are checked for uniqueness
// correctly. Any attempt to create a new key with the same ID and type of an
// existing key should just overwrite the existing key instead of creating a new
// key.
TEST_F(SoftokenTest, CreateKeyUnique) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, "password"));

  int aesKeySize = PK11_GetBestKeyLength(slot.get(), CKM_AES_CBC);
  int des3KeySize = PK11_GetBestKeyLength(slot.get(), CKM_DES3_CBC);

  ScopedPK11SymKey key1(PK11_TokenKeyGen(slot.get(), CKM_AES_CBC, 0, aesKeySize,
                                         &keyID1Item, true, nullptr));

  // No new key should be generated here, as the ID and the type match.
  ScopedPK11SymKey key2(PK11_TokenKeyGen(slot.get(), CKM_AES_CBC, 0, aesKeySize,
                                         &keyID1Item, true, nullptr));
  EXPECT_EQ(key1->objectID, key2->objectID);

  // This should generate a new key, as the type differs.
  ScopedPK11SymKey key3(PK11_TokenKeyGen(
      slot.get(), CKM_DES3_CBC, 0, des3KeySize, &keyID1Item, true, nullptr));
  EXPECT_NE(key1->objectID, key3->objectID);

  // This should generate a new key, as the ID differs.
  ScopedPK11SymKey key4(PK11_TokenKeyGen(slot.get(), CKM_AES_CBC, 0, aesKeySize,
                                         &keyID2Item, true, nullptr));
  EXPECT_NE(key1->objectID, key4->objectID);

  // This should generate a new key, as no ID is specified.
  ScopedPK11SymKey key5(PK11_TokenKeyGen(slot.get(), CKM_AES_CBC, 0, aesKeySize,
                                         NULL, true, nullptr));
  EXPECT_NE(key1->objectID, key5->objectID);

  // The ID is not specified again. This should create a new key different from
  // the previous one.
  ScopedPK11SymKey key6(PK11_TokenKeyGen(slot.get(), CKM_AES_CBC, 0, aesKeySize,
                                         NULL, true, nullptr));
  EXPECT_NE(key5->objectID, key6->objectID);
}

// Disabled on MacOS because of Bug 1962505
// (Skip test is insufficient because the error happens during
// test class construction)
#if !GTEST_OS_MAC

class SoftokenNonAsciiTest : public SoftokenTest {
 protected:
  SoftokenNonAsciiTest() : SoftokenTest("SoftokenTest.\xF7-") {}
};

TEST_F(SoftokenNonAsciiTest, NonAsciiPathWorking) {
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, nullptr));
  EXPECT_EQ(SECSuccess, PK11_ResetToken(slot.get(), nullptr));
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, nullptr));
}
#endif

// This is just any X509 certificate. Its contents don't matter.
static unsigned char certDER[] = {
    0x30, 0x82, 0x01, 0xEF, 0x30, 0x82, 0x01, 0x94, 0xA0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x14, 0x49, 0xC4, 0xC4, 0x4A, 0xB6, 0x86, 0x07, 0xA3, 0x06,
    0xDC, 0x4D, 0xC8, 0xC3, 0xFE, 0xC7, 0x21, 0x3A, 0x2D, 0xE4, 0xDA, 0x30,
    0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
    0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C,
    0x04, 0x74, 0x65, 0x73, 0x74, 0x30, 0x22, 0x18, 0x0F, 0x32, 0x30, 0x31,
    0x35, 0x31, 0x31, 0x32, 0x38, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A,
    0x18, 0x0F, 0x32, 0x30, 0x31, 0x38, 0x30, 0x32, 0x30, 0x35, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, 0x74, 0x65, 0x73, 0x74, 0x30, 0x82,
    0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
    0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00, 0x30, 0x82,
    0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00, 0xBA, 0x88, 0x51, 0xA8, 0x44,
    0x8E, 0x16, 0xD6, 0x41, 0xFD, 0x6E, 0xB6, 0x88, 0x06, 0x36, 0x10, 0x3D,
    0x3C, 0x13, 0xD9, 0xEA, 0xE4, 0x35, 0x4A, 0xB4, 0xEC, 0xF5, 0x68, 0x57,
    0x6C, 0x24, 0x7B, 0xC1, 0xC7, 0x25, 0xA8, 0xE0, 0xD8, 0x1F, 0xBD, 0xB1,
    0x9C, 0x06, 0x9B, 0x6E, 0x1A, 0x86, 0xF2, 0x6B, 0xE2, 0xAF, 0x5A, 0x75,
    0x6B, 0x6A, 0x64, 0x71, 0x08, 0x7A, 0xA5, 0x5A, 0xA7, 0x45, 0x87, 0xF7,
    0x1C, 0xD5, 0x24, 0x9C, 0x02, 0x7E, 0xCD, 0x43, 0xFC, 0x1E, 0x69, 0xD0,
    0x38, 0x20, 0x29, 0x93, 0xAB, 0x20, 0xC3, 0x49, 0xE4, 0xDB, 0xB9, 0x4C,
    0xC2, 0x6B, 0x6C, 0x0E, 0xED, 0x15, 0x82, 0x0F, 0xF1, 0x7E, 0xAD, 0x69,
    0x1A, 0xB1, 0xD3, 0x02, 0x3A, 0x8B, 0x2A, 0x41, 0xEE, 0xA7, 0x70, 0xE0,
    0x0F, 0x0D, 0x8D, 0xFD, 0x66, 0x0B, 0x2B, 0xB0, 0x24, 0x92, 0xA4, 0x7D,
    0xB9, 0x88, 0x61, 0x79, 0x90, 0xB1, 0x57, 0x90, 0x3D, 0xD2, 0x3B, 0xC5,
    0xE0, 0xB8, 0x48, 0x1F, 0xA8, 0x37, 0xD3, 0x88, 0x43, 0xEF, 0x27, 0x16,
    0xD8, 0x55, 0xB7, 0x66, 0x5A, 0xAA, 0x7E, 0x02, 0x90, 0x2F, 0x3A, 0x7B,
    0x10, 0x80, 0x06, 0x24, 0xCC, 0x1C, 0x6C, 0x97, 0xAD, 0x96, 0x61, 0x5B,
    0xB7, 0xE2, 0x96, 0x12, 0xC0, 0x75, 0x31, 0xA3, 0x0C, 0x91, 0xDD, 0xB4,
    0xCA, 0xF7, 0xFC, 0xAD, 0x1D, 0x25, 0xD3, 0x09, 0xEF, 0xB9, 0x17, 0x0E,
    0xA7, 0x68, 0xE1, 0xB3, 0x7B, 0x2F, 0x22, 0x6F, 0x69, 0xE3, 0xB4, 0x8A,
    0x95, 0x61, 0x1D, 0xEE, 0x26, 0xD6, 0x25, 0x9D, 0xAB, 0x91, 0x08, 0x4E,
    0x36, 0xCB, 0x1C, 0x24, 0x04, 0x2C, 0xBF, 0x16, 0x8B, 0x2F, 0xE5, 0xF1,
    0x8F, 0x99, 0x17, 0x31, 0xB8, 0xB3, 0xFE, 0x49, 0x23, 0xFA, 0x72, 0x51,
    0xC4, 0x31, 0xD5, 0x03, 0xAC, 0xDA, 0x18, 0x0A, 0x35, 0xED, 0x8D, 0x02,
    0x03, 0x01, 0x00, 0x01, 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
    0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20,
    0x5C, 0x75, 0x51, 0x9F, 0x13, 0x11, 0x50, 0xCD, 0x5D, 0x8A, 0xDE, 0x20,
    0xA3, 0xBC, 0x06, 0x30, 0x91, 0xFF, 0xB2, 0x73, 0x75, 0x5F, 0x31, 0x64,
    0xEC, 0xFD, 0xCB, 0x42, 0x80, 0x0A, 0x70, 0xE6, 0x02, 0x21, 0x00, 0x82,
    0x12, 0xF7, 0xE5, 0xEA, 0x40, 0x27, 0xFD, 0xF7, 0xC0, 0x0E, 0x25, 0xF3,
    0x3E, 0x34, 0x95, 0x80, 0xB9, 0xA3, 0x38, 0xE0, 0x56, 0x68, 0xDA, 0xE5,
    0xC1, 0xF5, 0x37, 0xC7, 0xB5, 0xCE, 0x0D};

struct PasswordPair {
  const char *mInitialPassword;
  const char *mSecondPassword;
};

class SoftokenPasswordChangeTest
    : public SoftokenTest,
      public ::testing::WithParamInterface<PasswordPair> {};

TEST_P(SoftokenPasswordChangeTest, KeepTrustAfterPasswordChange) {
  const PasswordPair &passwords = GetParam();
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  // Set a password.
  EXPECT_EQ(SECSuccess,
            PK11_InitPin(slot.get(), nullptr, passwords.mInitialPassword));
  SECItem certDERItem = {siBuffer, certDER, sizeof(certDER)};
  // Import a certificate.
  ScopedCERTCertificate cert(CERT_NewTempCertificate(
      CERT_GetDefaultCertDB(), &certDERItem, nullptr, true, true));
  EXPECT_TRUE(cert);
  SECStatus result =
      PK11_ImportCert(slot.get(), cert.get(), CK_INVALID_HANDLE, "test", false);
  EXPECT_EQ(SECSuccess, result);
  // Set a trust value.
  CERTCertTrust trust = {CERTDB_TRUSTED_CLIENT_CA | CERTDB_NS_TRUSTED_CA |
                             CERTDB_TRUSTED_CA | CERTDB_VALID_CA,
                         0, 0};
  result = CERT_ChangeCertTrust(nullptr, cert.get(), &trust);
  EXPECT_EQ(SECSuccess, result);
  // Release the certificate to ensure we get it from the DB rather than an
  // in-memory cache, below.
  cert = nullptr;
  // Change the password.
  result = PK11_ChangePW(slot.get(), passwords.mInitialPassword,
                         passwords.mSecondPassword);
  EXPECT_EQ(SECSuccess, result);
  // Look up the certificate again.
  ScopedCERTCertificate newCert(
      PK11_FindCertFromDERCertItem(slot.get(), &certDERItem, nullptr));
  EXPECT_TRUE(newCert.get());
  // The trust should be the same as before.
  CERTCertTrust newTrust = {0, 0, 0};
  result = CERT_GetCertTrust(newCert.get(), &newTrust);
  EXPECT_EQ(SECSuccess, result);
  EXPECT_EQ(trust.sslFlags, newTrust.sslFlags);
  EXPECT_EQ(trust.emailFlags, newTrust.emailFlags);
  EXPECT_EQ(trust.objectSigningFlags, newTrust.objectSigningFlags);
}

static const PasswordPair PASSWORD_CHANGE_TESTS[] = {
    {"password", ""},           // non-empty to empty password
    {"", "password"},           // empty to non-empty password
    {"password", "password2"},  // non-empty to non-empty password
};

INSTANTIATE_TEST_SUITE_P(SoftokenPasswordChangeTests,
                         SoftokenPasswordChangeTest,
                         ::testing::ValuesIn(PASSWORD_CHANGE_TESTS));

class SoftokenNoDBTest : public ::testing::Test {};

TEST_F(SoftokenNoDBTest, NeedUserInitNoDB) {
  ASSERT_EQ(SECSuccess, NSS_NoDB_Init("."));
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);
  EXPECT_EQ(PR_FALSE, PK11_NeedUserInit(slot.get()));

  // When shutting down in here we have to release the slot first.
  slot = nullptr;
  ASSERT_EQ(SECSuccess, NSS_Shutdown());
}

SECStatus test_dh_value(const PQGParams *params, const SECItem *pub_key_value,
                        PRBool genFailOK, time_t *time) {
  SECKEYDHParams dh_params;
  dh_params.base = params->base;
  dh_params.prime = params->prime;

  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  EXPECT_TRUE(slot);
  if (!slot) return SECFailure;

  /* create a private/public key pair in with the given params */
  SECKEYPublicKey *pub_tmp = nullptr;
  ScopedSECKEYPrivateKey priv_key(
      PK11_GenerateKeyPair(slot.get(), CKM_DH_PKCS_KEY_PAIR_GEN, &dh_params,
                           &pub_tmp, PR_FALSE, PR_TRUE, nullptr));
  if ((genFailOK) && ((priv_key.get() == nullptr) || (pub_tmp == nullptr))) {
    return SECFailure;
  }
  EXPECT_NE(nullptr, priv_key.get())
      << "PK11_GenerateKeyPair failed: " << PORT_ErrorToName(PORT_GetError());
  EXPECT_NE(nullptr, pub_tmp);
  if ((priv_key.get() == nullptr) || (pub_tmp == nullptr)) return SECFailure;
  ScopedSECKEYPublicKey pub_key(pub_tmp);
  ScopedSECKEYPublicKey peer_pub_key_manager(nullptr);
  SECKEYPublicKey *peer_pub_key = pub_key.get();

  /* if a subprime has been given set it on the PKCS #11 key */
  if (params->subPrime.data != nullptr) {
    SECStatus rv;
    EXPECT_EQ(SECSuccess, rv = PK11_WriteRawAttribute(
                              PK11_TypePrivKey, priv_key.get(), CKA_SUBPRIME,
                              (SECItem *)&params->subPrime))
        << "PK11_WriteRawAttribute failed: "
        << PORT_ErrorToString(PORT_GetError());
    if (rv != SECSuccess) {
      return rv;
    }
  }

  /* find if we weren't passed a public value in, use the
   * one we just generated */
  if (pub_key_value && pub_key_value->data) {
    peer_pub_key = SECKEY_CopyPublicKey(pub_key.get());
    EXPECT_NE(nullptr, peer_pub_key);
    if (peer_pub_key == nullptr) {
      return SECFailure;
    }
    peer_pub_key->u.dh.publicValue = *pub_key_value;
    peer_pub_key_manager.reset(peer_pub_key);
  }

  /* now do the derive. time it and return the time if
   * the caller requested it. */
  auto start = high_resolution_clock::now();
  ScopedPK11SymKey derivedKey(PK11_PubDerive(
      priv_key.get(), peer_pub_key, PR_FALSE, nullptr, nullptr,
      CKM_DH_PKCS_DERIVE, CKM_HKDF_DERIVE, CKA_DERIVE, 32, nullptr));
  auto stop = high_resolution_clock::now();
  if (!derivedKey) {
    std::cerr << "PK11_PubDerive failed: "
              << PORT_ErrorToString(PORT_GetError()) << std::endl;
  }

  if (time) {
    auto duration = duration_cast<microseconds>(stop - start);
    *time = duration.count();
  }
  return derivedKey ? SECSuccess : SECFailure;
}

class SoftokenDhTest : public SoftokenTest {
 protected:
  SoftokenDhTest() : SoftokenTest("SoftokenDhTest.d-") {}
#ifdef NSS_USE_TIMING_CODE
  time_t reference_time[CLASS_LAST] = {0};
#endif

  virtual void SetUp() {
    SoftokenTest::SetUp();

#ifdef NSS_USE_TIMING_CODE
    ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
    ASSERT_TRUE(slot);

    time_t time;
    for (int i = CLASS_FIRST; i < CLASS_LAST; i++) {
      PQGParams params;
      params.prime.data = (unsigned char *)reference_prime[i];
      params.prime.len = reference_prime_len[i];
      params.base.data = (unsigned char *)g2;
      params.base.len = sizeof(g2);
      params.subPrime.data = nullptr;
      params.subPrime.len = 0;
      ASSERT_EQ(SECSuccess, test_dh_value(&params, nullptr, PR_FALSE, &time));
      reference_time[i] = time / 2 + 3 * time;
    }
#endif
  };
};

const char *param_value(DhParamType param_type) {
  switch (param_type) {
    case TLS_APPROVED:
      return "TLS_APPROVED";
    case IKE_APPROVED:
      return "IKE_APPROVED";
    case SAFE_PRIME:
      return "SAFE_PRIME";
    case SAFE_PRIME_WITH_SUBPRIME:
      return "SAFE_PRIME_WITH_SUBPRIME";
    case KNOWN_SUBPRIME:
      return "KNOWN_SUBPRIME";
    case UNKNOWN_SUBPRIME:
      return "UNKNOWN_SUBPRIME";
    case WRONG_SUBPRIME:
      return "WRONG_SUBPRIME";
    case BAD_PUB_KEY:
      return "BAD_PUB_KEY";
  }
  return "**Invalid**";
}

const char *key_value(DhKeyClass key_class) {
  switch (key_class) {
    case CLASS_1536:
      return "CLASS_1536";
    case CLASS_2048:
      return "CLASS_2048";
    case CLASS_3072:
      return "CLASS_3072";
    case CLASS_4096:
      return "CLASS_4096";
    case CLASS_6144:
      return "CLASS_6144";
    case CLASS_8192:
      return "CLASS_8192";
    case CLASS_LAST:
      break;
  }
  return "**Invalid**";
}

class SoftokenDhValidate : public SoftokenDhTest,
                           public ::testing::WithParamInterface<DhTestVector> {
};

/* test the DH validation process. In non-fips mode, only BAD_PUB_KEY tests
 * should fail */
TEST_P(SoftokenDhValidate, DhVectors) {
  const DhTestVector dhTestValues = GetParam();
  std::string testId = (char *)(dhTestValues.id);
  std::string err = "Test(" + testId + ") failed";
  SECStatus rv;
  time_t time;

  PQGParams params;
  params.prime = dhTestValues.p;
  params.base = dhTestValues.g;
  params.subPrime = dhTestValues.q;

  std::cerr << "Test: " + testId << std::endl
            << "param_type: " << param_value(dhTestValues.param_type)
            << ", key_class: " << key_value(dhTestValues.key_class) << std::endl
            << "p: " << DataBuffer(dhTestValues.p.data, dhTestValues.p.len)
            << std::endl
            << "g: " << DataBuffer(dhTestValues.g.data, dhTestValues.g.len)
            << std::endl
            << "q: " << DataBuffer(dhTestValues.q.data, dhTestValues.q.len)
            << std::endl
            << "pub_key: "
            << DataBuffer(dhTestValues.pub_key.data, dhTestValues.pub_key.len)
            << std::endl;
  rv = test_dh_value(&params, &dhTestValues.pub_key, PR_FALSE, &time);

  switch (dhTestValues.param_type) {
    case TLS_APPROVED:
    case IKE_APPROVED:
    case SAFE_PRIME:
    case UNKNOWN_SUBPRIME:
      EXPECT_EQ(SECSuccess, rv) << err;
#ifdef NSS_USE_TIMING_CODE
      EXPECT_LE(time, reference_time[dhTestValues.key_class]) << err;
#endif
      break;
    case KNOWN_SUBPRIME:
    case SAFE_PRIME_WITH_SUBPRIME:
      EXPECT_EQ(SECSuccess, rv) << err;
#ifdef NSS_USE_TIMING_CODE
      EXPECT_GT(time, reference_time[dhTestValues.key_class]) << err;
#endif
      break;
    case WRONG_SUBPRIME:
    case BAD_PUB_KEY:
      EXPECT_EQ(SECFailure, rv) << err;
      break;
  }
}

INSTANTIATE_TEST_SUITE_P(DhValidateCases, SoftokenDhValidate,
                         ::testing::ValuesIn(DH_TEST_VECTORS));

// PK11_ObjectGetFIPSStatus() returns the FIPS indicator state of the PKCS#11
// object backing an NSS object.

// An unknown PK11ObjectType has no backing PKCS#11 handle, so the status is
// PR_FALSE and SEC_ERROR_UNKNOWN_OBJECT_TYPE is set. This path does not depend
// on FIPS mode.
TEST_F(SoftokenTest, ObjectGetFIPSStatusUnknownType) {
  char dummy = 0;
  PORT_SetError(0);
  EXPECT_EQ(PR_FALSE, PK11_ObjectGetFIPSStatus((PK11ObjectType)7, &dummy));
  EXPECT_EQ(SEC_ERROR_UNKNOWN_OBJECT_TYPE, PORT_GetError());
}

// In the non-FIPS internal token every object is flagged non-approved
// (sftk_operationIsFIPS() short-circuits to PR_FALSE when the slot is not a
// FIPS slot), so even a key generated with an otherwise-approved mechanism
// reports a PR_FALSE status here.
TEST_F(SoftokenTest, ObjectGetFIPSStatusNonFips) {
  ASSERT_FALSE(PK11_IsFIPS());
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  ScopedPK11SymKey key(
      PK11_KeyGen(slot.get(), CKM_AES_KEY_GEN, nullptr, 32, nullptr));
  ASSERT_TRUE(key);

  EXPECT_EQ(PR_FALSE, PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, key.get()));
}

// Negative companion to SoftokenFipsObjectTest.MlKemEncapsulateDecapsulateIsFips
// below. In the non-FIPS internal token sftk_operationIsFIPS() short-circuits
// to PR_FALSE (lib/softoken/pkcs11u.c, the slot check) before the algorithm
// table is consulted, so a successful ML-KEM encapsulate/decapsulate reports a
// non-approved status here, even though the identical operation is approved
// in FIPS mode. This confirms the KEM indicator tracks the slot rather than
// being hardcoded.
TEST_F(SoftokenTest, ObjectGetFIPSStatusMlKemNonFips) {
  ASSERT_FALSE(PK11_IsFIPS());
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_768;
  SECKEYPublicKey *pubRaw = nullptr;
  ScopedSECKEYPrivateKey priv(
      PK11_GenerateKeyPair(slot.get(), CKM_ML_KEM_KEY_PAIR_GEN, &paramSet,
                           &pubRaw, PR_FALSE, PR_FALSE, nullptr));
  ScopedSECKEYPublicKey pub(pubRaw);
  ASSERT_TRUE(priv) << "keygen failed: " << PORT_ErrorToName(PORT_GetError());
  ASSERT_TRUE(pub);

  PK11SymKey *encSecretRaw = nullptr;
  SECItem *ciphertextRaw = nullptr;
  ASSERT_EQ(SECSuccess,
            PK11_Encapsulate(pub.get(), CKM_HKDF_DERIVE, PK11_ATTR_SESSION,
                             CKF_DERIVE, &encSecretRaw, &ciphertextRaw));
  ScopedPK11SymKey encSecret(encSecretRaw);
  ScopedSECItem ciphertext(ciphertextRaw);
  ASSERT_TRUE(encSecret);
  ASSERT_TRUE(ciphertext);

  EXPECT_EQ(PR_FALSE,
            PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, encSecret.get()));

  PK11SymKey *decSecretRaw = nullptr;
  ASSERT_EQ(SECSuccess,
            PK11_Decapsulate(priv.get(), ciphertext.get(), CKM_HKDF_DERIVE,
                             PK11_ATTR_SESSION, CKF_DERIVE, &decSecretRaw));
  ScopedPK11SymKey decSecret(decSecretRaw);
  ASSERT_TRUE(decSecret);

  EXPECT_EQ(PR_FALSE,
            PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, decSecret.get()));
}

#ifndef NSS_FIPS_DISABLED

class SoftokenFipsTest : public SoftokenTest {
 protected:
  SoftokenFipsTest() : SoftokenTest("SoftokenFipsTest.d-") {}
  SoftokenFipsTest(const std::string &prefix) : SoftokenTest(prefix) {}

  virtual void SetUp() {
    SoftokenTest::SetUp();

    // Turn on FIPS mode (code borrowed from FipsMode in modutil/pk11.c)
    char *internal_name;
    ASSERT_FALSE(PK11_IsFIPS());
    internal_name = PR_smprintf("%s", SECMOD_GetInternalModule()->commonName);
    ASSERT_EQ(SECSuccess, SECMOD_DeleteInternalModule(internal_name))
        << PORT_ErrorToName(PORT_GetError());
    PR_smprintf_free(internal_name);
    ASSERT_TRUE(PK11_IsFIPS());
  }
};

class SoftokenFipsDhTest : public SoftokenFipsTest {
 protected:
  SoftokenFipsDhTest() : SoftokenFipsTest("SoftokenFipsDhTest.d-") {}
#ifdef NSS_USE_TIMING_CODE
  time_t reference_time[CLASS_LAST] = {0};
#endif

  virtual void SetUp() {
    SoftokenFipsTest::SetUp();

    ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
    ASSERT_TRUE(slot);

    ASSERT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, ""));
    ASSERT_EQ(SECSuccess, PK11_Authenticate(slot.get(), PR_FALSE, nullptr));

#ifdef NSS_USE_TIMING_CODE
    time_t time;
    for (int i = CLASS_FIRST; i < CLASS_LAST; i++) {
      PQGParams params;
      params.prime.data = (unsigned char *)reference_prime[i];
      params.prime.len = reference_prime_len[i];
      params.base.data = (unsigned char *)g2;
      params.base.len = sizeof(g2);
      params.subPrime.data = nullptr;
      params.subPrime.len = 0;
      ASSERT_EQ(SECSuccess, test_dh_value(&params, nullptr, PR_FALSE, &time));
      reference_time[i] = time / 2 + 3 * time;
    }
#endif
  };
};

const std::vector<std::string> kFipsPasswordCases[] = {
    // FIPS level1 -> level1 -> level1
    {"", "", ""},
    // FIPS level1 -> level1 -> level2
    {"", "", "strong-_123"},
    // FIXME: this should work: FIPS level1 -> level2 -> level2
    // {"", "strong-_123", "strong-_456"},
    // FIPS level2 -> level2 -> level2
    {"strong-_123", "strong-_456", "strong-_123"}};

const std::vector<std::string> kFipsPasswordBadCases[] = {
    // FIPS level1 -> level2 -> level1
    {"", "strong-_123", ""},
    // FIPS level2 -> level1 -> level1
    {"strong-_123", ""},
    // FIPS level2 -> level2 -> level1
    {"strong-_123", "strong-_456", ""},
    // initialize with a weak password
    {"weak"},
    // FIPS level1 -> weak password
    {"", "weak"},
    // FIPS level2 -> weak password
    {"strong-_123", "weak"}};

class SoftokenFipsPasswordTest
    : public SoftokenFipsTest,
      public ::testing::WithParamInterface<std::vector<std::string>> {};

class SoftokenFipsBadPasswordTest
    : public SoftokenFipsTest,
      public ::testing::WithParamInterface<std::vector<std::string>> {};

TEST_P(SoftokenFipsPasswordTest, SetPassword) {
  const std::vector<std::string> &passwords = GetParam();
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);

  auto it = passwords.begin();
  auto prev_it = it;
  EXPECT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, (*it).c_str()));
  for (it++; it != passwords.end(); it++, prev_it++) {
    EXPECT_EQ(SECSuccess,
              PK11_ChangePW(slot.get(), (*prev_it).c_str(), (*it).c_str()));
  }
}

TEST_P(SoftokenFipsBadPasswordTest, SetBadPassword) {
  const std::vector<std::string> &passwords = GetParam();
  ScopedPK11SlotInfo slot(PK11_GetInternalKeySlot());
  ASSERT_TRUE(slot);

  auto it = passwords.begin();
  auto prev_it = it;
  SECStatus rv = PK11_InitPin(slot.get(), nullptr, (*it).c_str());
  if (it + 1 == passwords.end())
    EXPECT_EQ(SECFailure, rv);
  else
    EXPECT_EQ(SECSuccess, rv);
  for (it++; it != passwords.end(); it++, prev_it++) {
    rv = PK11_ChangePW(slot.get(), (*prev_it).c_str(), (*it).c_str());
    if (it + 1 == passwords.end())
      EXPECT_EQ(SECFailure, rv);
    else
      EXPECT_EQ(SECSuccess, rv);
  }
}

class SoftokenFipsDhValidate
    : public SoftokenFipsDhTest,
      public ::testing::WithParamInterface<DhTestVector> {};

/* test the DH validation process. In fips mode, primes with unknown
 * subprimes, and all sorts of bad public keys should fail */
TEST_P(SoftokenFipsDhValidate, DhVectors) {
  const DhTestVector dhTestValues = GetParam();
  std::string testId = (char *)(dhTestValues.id);
  std::string err = "Test(" + testId + ") failed";
  time_t time;
  PRBool genFailOK = PR_FALSE;
  SECStatus rv;

  PQGParams params;
  params.prime = dhTestValues.p;
  params.base = dhTestValues.g;
  params.subPrime = dhTestValues.q;
  std::cerr << "Test:" + testId << std::endl
            << "param_type: " << param_value(dhTestValues.param_type)
            << ", key_class: " << key_value(dhTestValues.key_class) << std::endl
            << "p: " << DataBuffer(dhTestValues.p.data, dhTestValues.p.len)
            << std::endl
            << "g: " << DataBuffer(dhTestValues.g.data, dhTestValues.g.len)
            << std::endl
            << "q: " << DataBuffer(dhTestValues.q.data, dhTestValues.q.len)
            << std::endl
            << "pub_key: "
            << DataBuffer(dhTestValues.pub_key.data, dhTestValues.pub_key.len)
            << std::endl;

  if ((dhTestValues.param_type != TLS_APPROVED) &&
      (dhTestValues.param_type != IKE_APPROVED)) {
    genFailOK = PR_TRUE;
  }
  rv = test_dh_value(&params, &dhTestValues.pub_key, genFailOK, &time);

  switch (dhTestValues.param_type) {
    case TLS_APPROVED:
    case IKE_APPROVED:
      EXPECT_EQ(SECSuccess, rv) << err;
#ifdef NSS_USE_TIMING_CODE
      EXPECT_LE(time, reference_time[dhTestValues.key_class]) << err;
#endif
      break;
    case SAFE_PRIME:
    case SAFE_PRIME_WITH_SUBPRIME:
    case KNOWN_SUBPRIME:
    case UNKNOWN_SUBPRIME:
    case WRONG_SUBPRIME:
    case BAD_PUB_KEY:
      EXPECT_EQ(SECFailure, rv) << err;
      break;
  }
}

// The hybrid KEM shared secret, as tls13_CombineHybridSecrets() derives it:
// the module combines the ML-KEM secret |kem| and the classical secret
// |classical| in the order the pre-defined |scheme| defines.
static PK11SymKey *HybridCombine(PK11SymKey *kem, PK11SymKey *classical,
                                 CK_NSS_HYBRID_KEM_SCHEME scheme,
                                 int keySize = 0) {
  CK_NSS_HYBRID_KEM_COMBINE_PARAMS params = {};
  params.scheme = scheme;
  params.hClassicalSecret = PK11_GetSymKeyHandle(classical);
  SECItem p = {siBuffer, (unsigned char *)&params, sizeof(params)};
  return PK11_Derive(kem, CKM_NSS_HYBRID_KEM_COMBINE, &p, CKM_HKDF_DERIVE,
                     CKA_DERIVE, keySize);
}

// FIPS indicator for HKDF-Extract in the TLS 1.3 key schedule, driven through
// PKCS #11 the way libssl does it (tls13hkdf.c).
class SoftokenFipsHkdfTest : public SoftokenFipsTest {
 protected:
  SoftokenFipsHkdfTest() : SoftokenFipsTest("SoftokenFipsHkdfTest.d-") {}

  virtual void SetUp() {
    SoftokenFipsTest::SetUp();

    // FIPS crypto operations (including key generation) require an
    // authenticated session.
    ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
    ASSERT_TRUE(slot);
    ASSERT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, ""));
    ASSERT_EQ(SECSuccess, PK11_Authenticate(slot.get(), PR_FALSE, nullptr));
  }

  static PRBool Fips(PK11SymKey *k) {
    return PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, k);
  }

  // tls13_HkdfExtract(): salt is a key handle (or NULL), ikm is the base key.
  static PK11SymKey *Extract(PK11SymKey *salt, PK11SymKey *ikm) {
    CK_HKDF_PARAMS params = {};
    params.bExtract = CK_TRUE;
    params.bExpand = CK_FALSE;
    params.prfHashMechanism = CKM_SHA256;
    if (salt) {
      params.ulSaltType = CKF_HKDF_SALT_KEY;
      params.hSaltKey = PK11_GetSymKeyHandle(salt);
    } else {
      params.ulSaltType = CKF_HKDF_SALT_NULL;
      params.hSaltKey = CK_INVALID_HANDLE;
    }
    SECItem p = {siBuffer, (unsigned char *)&params, sizeof(params)};
    return PK11_Derive(ikm, CKM_HKDF_DERIVE, &p, CKM_HKDF_DERIVE, CKA_DERIVE,
                       0);
  }

  // tls13_HkdfExpandLabelGeneral() with the "tls13 " prefix and a SHA-256
  // sized output.
  static PK11SymKey *DeriveSecret(PK11SymKey *prk, const char *label) {
    uint8_t emptyHash[32];
    if (PK11_HashBuf(SEC_OID_SHA256, emptyHash, (const unsigned char *)"",
                     0) != SECSuccess) {
      return nullptr;
    }
    std::string full = std::string("tls13 ") + label;
    std::vector<uint8_t> info;
    info.push_back(0);
    info.push_back(sizeof(emptyHash));
    info.push_back(full.size());
    info.insert(info.end(), full.begin(), full.end());
    info.push_back(sizeof(emptyHash));
    info.insert(info.end(), emptyHash, emptyHash + sizeof(emptyHash));

    CK_HKDF_PARAMS params = {};
    params.bExtract = CK_FALSE;
    params.bExpand = CK_TRUE;
    params.prfHashMechanism = CKM_SHA256;
    params.pInfo = info.data();
    params.ulInfoLen = info.size();
    SECItem p = {siBuffer, (unsigned char *)&params, sizeof(params)};
    return PK11_Derive(prk, CKM_HKDF_DERIVE, &p, CKM_HKDF_DERIVE, CKA_DERIVE,
                       sizeof(emptyHash));
  }

  // An ECDH shared secret on |curve|, as tls13_HandleKeyShare() derives it.
  // A non-zero |keySize| truncates or pads the secret to that length.
  static void EcdhSecret(PK11SlotInfo *slot, SECOidTag curve,
                         ScopedPK11SymKey &secret, int keySize = 0) {
    SECOidData *oid = SECOID_FindOIDByTag(curve);
    ASSERT_TRUE(oid);
    std::vector<uint8_t> buf(2 + oid->oid.len);
    buf[0] = SEC_ASN1_OBJECT_ID;
    buf[1] = oid->oid.len;
    memcpy(buf.data() + 2, oid->oid.data, oid->oid.len);
    SECItem ecParams = {siBuffer, buf.data(), (unsigned)buf.size()};

    SECKEYPublicKey *pubRaw = nullptr;
    ScopedSECKEYPrivateKey priv1(PK11_GenerateKeyPair(
        slot, CKM_EC_KEY_PAIR_GEN, &ecParams, &pubRaw, PR_FALSE, PR_TRUE,
        nullptr));
    ScopedSECKEYPublicKey pub1(pubRaw);
    ASSERT_TRUE(priv1) << PORT_ErrorToName(PORT_GetError());
    pubRaw = nullptr;
    ScopedSECKEYPrivateKey priv2(PK11_GenerateKeyPair(
        slot, CKM_EC_KEY_PAIR_GEN, &ecParams, &pubRaw, PR_FALSE, PR_TRUE,
        nullptr));
    ScopedSECKEYPublicKey pub2(pubRaw);
    ASSERT_TRUE(priv2) << PORT_ErrorToName(PORT_GetError());

    secret.reset(PK11_PubDeriveWithKDF(
        priv1.get(), pub2.get(), PR_FALSE, nullptr, nullptr, CKM_ECDH1_DERIVE,
        CKM_HKDF_DERIVE, CKA_DERIVE, keySize, CKD_NULL, nullptr, nullptr));
    ASSERT_TRUE(secret) << PORT_ErrorToName(PORT_GetError());
  }

  // An ML-KEM shared secret, as tls13_HandleKEMKey() (server, encapsulate)
  // derives it.
  static void MlKemSecret(PK11SlotInfo *slot,
                          CK_ML_KEM_PARAMETER_SET_TYPE paramSet,
                          ScopedPK11SymKey &secret) {
    SECKEYPublicKey *pubRaw = nullptr;
    ScopedSECKEYPrivateKey priv(
        PK11_GenerateKeyPair(slot, CKM_ML_KEM_KEY_PAIR_GEN, &paramSet, &pubRaw,
                             PR_FALSE, PR_TRUE, nullptr));
    ScopedSECKEYPublicKey pub(pubRaw);
    ASSERT_TRUE(priv) << PORT_ErrorToName(PORT_GetError());
    PK11SymKey *kemRaw = nullptr;
    SECItem *ctRaw = nullptr;
    ASSERT_EQ(SECSuccess,
              PK11_Encapsulate(pub.get(), CKM_HKDF_DERIVE, PK11_ATTR_SESSION,
                               CKF_DERIVE, &kemRaw, &ctRaw))
        << PORT_ErrorToName(PORT_GetError());
    secret.reset(kemRaw);
    ScopedSECItem ct(ctRaw);
  }

  // A fingerprint of a (sensitive) secret, to compare two secrets' values:
  // HKDF (NULL salt) into an AES key, which encrypts a zero block.
  static std::vector<uint8_t> Fingerprint(PK11SymKey *secret) {
    CK_HKDF_PARAMS params = {};
    params.bExtract = CK_TRUE;
    params.bExpand = CK_TRUE;
    params.prfHashMechanism = CKM_SHA256;
    params.ulSaltType = CKF_HKDF_SALT_NULL;
    params.hSaltKey = CK_INVALID_HANDLE;
    SECItem p = {siBuffer, (unsigned char *)&params, sizeof(params)};
    ScopedPK11SymKey aes(PK11_Derive(secret, CKM_HKDF_DERIVE, &p, CKM_AES_ECB,
                                     CKA_ENCRYPT, 16));
    if (!aes) {
      return {};
    }
    uint8_t zero[16] = {0};
    std::vector<uint8_t> out(16);
    unsigned int outLen = 0;
    if (PK11_Encrypt(aes.get(), CKM_AES_ECB, nullptr, out.data(), &outLen,
                     out.size(), zero, sizeof(zero)) != SECSuccess ||
        outLen != out.size()) {
      return {};
    }
    return out;
  }
};

// sftk_HKDF() "case one": HKDF-Extract of a key agreement output with an
// HKDF-Expand salt (the TLS 1.3 handshake secret). An approved salt key must
// not be able to approve the extract of a non-approved key agreement output
// (standalone X25519).
TEST_F(SoftokenFipsHkdfTest, ExtractNonApprovedKeaWithApprovedSalt) {
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  // Early secret and its "derived" salt. These are not approved.
  static const uint8_t zeros[32] = {0};
  SECItem zeroItem = {siBuffer, const_cast<uint8_t *>(zeros), sizeof(zeros)};
  ScopedPK11SymKey zeroKey(PK11_ImportDataKey(slot.get(), CKM_HKDF_DERIVE,
                                              PK11_OriginUnwrap, CKA_DERIVE,
                                              &zeroItem, nullptr));
  ASSERT_TRUE(zeroKey);
  ScopedPK11SymKey early(Extract(nullptr, zeroKey.get()));
  ASSERT_TRUE(early);
  ScopedPK11SymKey derived0(DeriveSecret(early.get(), "derived"));
  ASSERT_TRUE(derived0);

  // A P-256 handshake secret is approved, and so is the "derived" salt
  // expanded from it. That gives an approved HKDF-Expand salt key.
  ScopedPK11SymKey p256;
  ASSERT_NO_FATAL_FAILURE(
      EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP256R1, p256));
  ASSERT_TRUE(Fips(p256.get()));
  ScopedPK11SymKey hs(Extract(derived0.get(), p256.get()));
  ASSERT_TRUE(hs);
  ASSERT_TRUE(Fips(hs.get()));
  ScopedPK11SymKey approvedSalt(DeriveSecret(hs.get(), "derived"));
  ASSERT_TRUE(approvedSalt);
  ASSERT_TRUE(Fips(approvedSalt.get()));

  // Standalone X25519 key agreement is not approved.
  ScopedPK11SymKey x25519;
  ASSERT_NO_FATAL_FAILURE(EcdhSecret(slot.get(), SEC_OID_CURVE25519, x25519));
  ASSERT_FALSE(Fips(x25519.get()));

  // The approved salt must not rescue the non-approved X25519 secret.
  ScopedPK11SymKey bad(Extract(approvedSalt.get(), x25519.get()));
  ASSERT_TRUE(bad);
  EXPECT_FALSE(Fips(bad.get()));

  // Control: the same salt with an approved P-256 secret stays approved.
  ScopedPK11SymKey p256b;
  ASSERT_NO_FATAL_FAILURE(
      EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP256R1, p256b));
  ScopedPK11SymKey good(Extract(approvedSalt.get(), p256b.get()));
  ASSERT_TRUE(good);
  EXPECT_TRUE(Fips(good.get()));
}

// CKM_CONCATENATE_BASE_AND_KEY is never approved, even for two key agreement
// outputs in the order of a TLS 1.3 hybrid group, at full length. The caller,
// not the module, would choose the components and their order (IG D.S
// Scenario 2 items 4 and 5). CKM_NSS_HYBRID_KEM_COMBINE is the approved
// hybrid KEM combiner.
TEST_F(SoftokenFipsHkdfTest, ConcatenateNotApproved) {
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  ScopedPK11SymKey p256a, p256b, x25519, mlkem768;
  ASSERT_NO_FATAL_FAILURE(
      EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP256R1, p256a));
  ASSERT_NO_FATAL_FAILURE(
      EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP256R1, p256b));
  ASSERT_NO_FATAL_FAILURE(EcdhSecret(slot.get(), SEC_OID_CURVE25519, x25519));
  ASSERT_NO_FATAL_FAILURE(MlKemSecret(slot.get(), CKP_ML_KEM_768, mlkem768));
  ASSERT_TRUE(Fips(p256a.get()));
  ASSERT_TRUE(Fips(p256b.get()));
  ASSERT_TRUE(Fips(mlkem768.get()));

  // P-256 || ML-KEM-768: the secp256r1mlkem768 order.
  ScopedPK11SymKey hybridOrder(PK11_ConcatSymKeys(
      p256a.get(), mlkem768.get(), CKM_HKDF_DERIVE, CKA_DERIVE));
  ASSERT_TRUE(hybridOrder);
  EXPECT_FALSE(Fips(hybridOrder.get()));

  // P-256 || X25519: not a pre-defined hybrid scheme.
  ScopedPK11SymKey p256X25519(PK11_ConcatSymKeys(
      p256a.get(), x25519.get(), CKM_HKDF_DERIVE, CKA_DERIVE));
  ASSERT_TRUE(p256X25519);
  EXPECT_FALSE(Fips(p256X25519.get()));

  // P-256 || P-256.
  ScopedPK11SymKey p256P256(PK11_ConcatSymKeys(
      p256a.get(), p256b.get(), CKM_HKDF_DERIVE, CKA_DERIVE));
  ASSERT_TRUE(p256P256);
  EXPECT_FALSE(Fips(p256P256.get()));
}

struct HybridScheme {
  const char *name;
  CK_NSS_HYBRID_KEM_SCHEME scheme;
  SECOidTag curve;
  CK_ML_KEM_PARAMETER_SET_TYPE paramSet;
  bool classicalFirst;
  unsigned int fullLen;
};

static const HybridScheme kHybridSchemes[] = {
    {"secp256r1mlkem768", CK_NSS_HYBRID_SECP256R1_MLKEM768,
     SEC_OID_SECG_EC_SECP256R1, CKP_ML_KEM_768, true, 32 + 32},
    {"secp384r1mlkem1024", CK_NSS_HYBRID_SECP384R1_MLKEM1024,
     SEC_OID_SECG_EC_SECP384R1, CKP_ML_KEM_1024, true, 48 + 32},
    {"mlkem768x25519", CK_NSS_HYBRID_X25519_MLKEM768, SEC_OID_CURVE25519,
     CKP_ML_KEM_768, false, 32 + 32},
};

// CKM_NSS_HYBRID_KEM_COMBINE produces each pre-defined scheme's combined
// secret, in the order the scheme (and so the TLS 1.3 group) defines, and it
// is approved. The module, not the caller, applies the order: the result is
// byte for byte the concatenation in that order whichever way round the
// caller might have meant it.
TEST_F(SoftokenFipsHkdfTest, HybridCombineApprovedSchemes) {
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  for (const HybridScheme &hs : kHybridSchemes) {
    SCOPED_TRACE(hs.name);
    ScopedPK11SymKey ecdh, kem;
    ASSERT_NO_FATAL_FAILURE(EcdhSecret(slot.get(), hs.curve, ecdh));
    ASSERT_NO_FATAL_FAILURE(MlKemSecret(slot.get(), hs.paramSet, kem));
    ASSERT_TRUE(Fips(kem.get()));

    ScopedPK11SymKey combined(HybridCombine(kem.get(), ecdh.get(), hs.scheme));
    ASSERT_TRUE(combined) << PORT_ErrorToName(PORT_GetError());
    EXPECT_TRUE(Fips(combined.get()));

    // An explicit full length (CKA_VALUE_LEN) is the same.
    ScopedPK11SymKey explicitFull(
        HybridCombine(kem.get(), ecdh.get(), hs.scheme, hs.fullLen));
    ASSERT_TRUE(explicitFull) << PORT_ErrorToName(PORT_GetError());
    EXPECT_EQ(hs.fullLen, PK11_GetKeyLength(explicitFull.get()));
    EXPECT_TRUE(Fips(explicitFull.get()));

    // Compare against the two plain concatenation orders.
    ScopedPK11SymKey ecdhFirst(PK11_ConcatSymKeys(
        ecdh.get(), kem.get(), CKM_HKDF_DERIVE, CKA_DERIVE));
    ScopedPK11SymKey kemFirst(PK11_ConcatSymKeys(kem.get(), ecdh.get(),
                                                 CKM_HKDF_DERIVE, CKA_DERIVE));
    ASSERT_TRUE(ecdhFirst);
    ASSERT_TRUE(kemFirst);
    std::vector<uint8_t> fp = Fingerprint(combined.get());
    std::vector<uint8_t> fpEcdhFirst = Fingerprint(ecdhFirst.get());
    std::vector<uint8_t> fpKemFirst = Fingerprint(kemFirst.get());
    ASSERT_FALSE(fp.empty());
    ASSERT_FALSE(fpEcdhFirst.empty());
    ASSERT_FALSE(fpKemFirst.empty());
    EXPECT_EQ(fp, Fingerprint(explicitFull.get()));
    if (hs.classicalFirst) {
      EXPECT_EQ(fpEcdhFirst, fp);
      EXPECT_NE(fpKemFirst, fp);
    } else {
      EXPECT_EQ(fpKemFirst, fp);
      EXPECT_NE(fpEcdhFirst, fp);
    }
  }
}

// CKM_NSS_HYBRID_KEM_COMBINE only offers the pre-defined schemes (IG D.S
// Scenario 2 item 4). Any other combination of components, a swapped base and
// parameter key, a modified component, an unknown scheme, or a truncated
// result is refused outright.
TEST_F(SoftokenFipsHkdfTest, HybridCombineRejectsOtherCombinations) {
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  ScopedPK11SymKey p256, p384, x25519, mlkem768, mlkem768b, mlkem1024;
  ASSERT_NO_FATAL_FAILURE(EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP256R1, p256));
  ASSERT_NO_FATAL_FAILURE(EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP384R1, p384));
  ASSERT_NO_FATAL_FAILURE(EcdhSecret(slot.get(), SEC_OID_CURVE25519, x25519));
  ASSERT_NO_FATAL_FAILURE(MlKemSecret(slot.get(), CKP_ML_KEM_768, mlkem768));
  ASSERT_NO_FATAL_FAILURE(MlKemSecret(slot.get(), CKP_ML_KEM_768, mlkem768b));
  ASSERT_NO_FATAL_FAILURE(MlKemSecret(slot.get(), CKP_ML_KEM_1024, mlkem1024));

  // Truncated (16 byte) and zero padded (48 byte) P-256 secrets.
  ScopedPK11SymKey p256Short, p256Long;
  ASSERT_NO_FATAL_FAILURE(
      EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP256R1, p256Short, 16));
  ASSERT_NO_FATAL_FAILURE(
      EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP256R1, p256Long, 48));
  // A 32 byte imported key.
  uint8_t raw[32];
  memset(raw, 0x42, sizeof(raw));
  SECItem rawItem = {siBuffer, raw, sizeof(raw)};
  ScopedPK11SymKey imported(PK11_ImportDataKey(slot.get(), CKM_HKDF_DERIVE,
                                               PK11_OriginUnwrap, CKA_DERIVE,
                                               &rawItem, nullptr));
  ASSERT_TRUE(imported);

  struct Bad {
    const char *what;
    PK11SymKey *kem;
    PK11SymKey *classical;
    CK_NSS_HYBRID_KEM_SCHEME scheme;
    int keySize;
  } bad[] = {
      // Wrong ML-KEM parameter set for the scheme.
      {"P-256 + ML-KEM-1024", mlkem1024.get(), p256.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      {"P-384 + ML-KEM-768", mlkem768.get(), p384.get(),
       CK_NSS_HYBRID_SECP384R1_MLKEM1024, 0},
      {"X25519 + ML-KEM-1024", mlkem1024.get(), x25519.get(),
       CK_NSS_HYBRID_X25519_MLKEM768, 0},
      // Wrong classical curve for the scheme.
      {"P-384 for secp256r1mlkem768", mlkem768.get(), p384.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      {"X25519 for secp256r1mlkem768", mlkem768.get(), x25519.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      {"P-256 for mlkem768x25519", mlkem768.get(), p256.get(),
       CK_NSS_HYBRID_X25519_MLKEM768, 0},
      // No ML-KEM component at all: P-256 + X25519, P-256 + P-256.
      {"P-256 + X25519", p256.get(), x25519.get(),
       CK_NSS_HYBRID_X25519_MLKEM768, 0},
      {"P-256 + P-256", p256.get(), p256.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      // ML-KEM + ML-KEM.
      {"ML-KEM-768 + ML-KEM-768", mlkem768.get(), mlkem768b.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      // Base and parameter keys swapped.
      {"swapped secp256r1mlkem768", p256.get(), mlkem768.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      {"swapped mlkem768x25519", x25519.get(), mlkem768.get(),
       CK_NSS_HYBRID_X25519_MLKEM768, 0},
      // Not the scheme's own, full length ECDH output.
      {"truncated P-256", mlkem768.get(), p256Short.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      {"padded P-256", mlkem768.get(), p256Long.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      {"imported classical key", mlkem768.get(), imported.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      {"imported ML-KEM key", imported.get(), p256.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 0},
      // Unknown schemes.
      {"scheme 0", mlkem768.get(), p256.get(), 0, 0},
      {"scheme 99", mlkem768.get(), p256.get(), 99, 0},
      // Truncated or over-long result.
      {"truncated result", mlkem768.get(), p256.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 48},
      {"Z only result", mlkem768.get(), p256.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 32},
      {"over-long result", mlkem768.get(), p256.get(),
       CK_NSS_HYBRID_SECP256R1_MLKEM768, 65},
  };
  for (const Bad &b : bad) {
    SCOPED_TRACE(b.what);
    ScopedPK11SymKey combined(
        HybridCombine(b.kem, b.classical, b.scheme, b.keySize));
    EXPECT_FALSE(combined);
  }

  // Control: the same keys in the pre-defined combination are accepted.
  ScopedPK11SymKey good(HybridCombine(mlkem768.get(), p256.get(),
                                      CK_NSS_HYBRID_SECP256R1_MLKEM768));
  ASSERT_TRUE(good) << PORT_ErrorToName(PORT_GetError());
  EXPECT_TRUE(Fips(good.get()));
}

// The combined secret is not tagged with a scheme, so it can't be used as a
// component of another hybrid.
TEST_F(SoftokenFipsHkdfTest, HybridCombineResultNotReusable) {
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  ScopedPK11SymKey p256, mlkem768;
  ASSERT_NO_FATAL_FAILURE(EcdhSecret(slot.get(), SEC_OID_SECG_EC_SECP256R1, p256));
  ASSERT_NO_FATAL_FAILURE(MlKemSecret(slot.get(), CKP_ML_KEM_768, mlkem768));
  ScopedPK11SymKey combined(HybridCombine(mlkem768.get(), p256.get(),
                                          CK_NSS_HYBRID_SECP256R1_MLKEM768));
  ASSERT_TRUE(combined);
  ScopedPK11SymKey again(HybridCombine(mlkem768.get(), combined.get(),
                                       CK_NSS_HYBRID_SECP256R1_MLKEM768));
  EXPECT_FALSE(again);
  ScopedPK11SymKey again2(HybridCombine(combined.get(), p256.get(),
                                        CK_NSS_HYBRID_SECP256R1_MLKEM768));
  EXPECT_FALSE(again2);
}

INSTANTIATE_TEST_SUITE_P(FipsPasswordCases, SoftokenFipsPasswordTest,
                         ::testing::ValuesIn(kFipsPasswordCases));

INSTANTIATE_TEST_SUITE_P(BadFipsPasswordCases, SoftokenFipsBadPasswordTest,
                         ::testing::ValuesIn(kFipsPasswordBadCases));

INSTANTIATE_TEST_SUITE_P(FipsDhCases, SoftokenFipsDhValidate,
                         ::testing::ValuesIn(DH_TEST_VECTORS));

// In FIPS mode the internal token is a FIPS slot, so PK11_ObjectGetFIPSStatus()
// reflects the per-object indicator computed at key generation: approved for a
// key generated with an approved mechanism and key size, non-approved
// otherwise. Contrasting the two proves the status tracks the object rather
// than returning a constant.
class SoftokenFipsObjectTest : public SoftokenFipsTest {
 protected:
  SoftokenFipsObjectTest() : SoftokenFipsTest("SoftokenFipsObjectTest.d-") {}

  virtual void SetUp() {
    SoftokenFipsTest::SetUp();

    // FIPS crypto operations (including key generation) require an
    // authenticated session. Authentication is token state and persists for
    // the test; the slot handle is released here so no reference is held
    // across TearDown's NSS_Shutdown().
    ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
    ASSERT_TRUE(slot);
    ASSERT_EQ(SECSuccess, PK11_InitPin(slot.get(), nullptr, ""));
    ASSERT_EQ(SECSuccess, PK11_Authenticate(slot.get(), PR_FALSE, nullptr));
  }
};

TEST_F(SoftokenFipsObjectTest, ApprovedKeyIsFips) {
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  // AES-256 key generation is FIPS approved.
  ScopedPK11SymKey key(
      PK11_KeyGen(slot.get(), CKM_AES_KEY_GEN, nullptr, 32, nullptr));
  ASSERT_TRUE(key);

  EXPECT_EQ(PR_TRUE, PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, key.get()));
}

TEST_F(SoftokenFipsObjectTest, NonApprovedKeyIsNotFips) {
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  // A 64-bit generic-secret key is below the FIPS minimum key size (112 bits).
  // It is still generated, but flagged as non-approved.
  ScopedPK11SymKey key(
      PK11_KeyGen(slot.get(), CKM_GENERIC_SECRET_KEY_GEN, nullptr, 8, nullptr));
  ASSERT_TRUE(key);

  EXPECT_EQ(PR_FALSE, PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, key.get()));
}

// ML-KEM encapsulate/decapsulate are FIPS approved. The shared secret produced
// by each operation must therefore carry an approved FIPS indicator. The
// indicator for these operations is computed from the FIPS algorithm table
// (consulted via sftk_operationIsFIPS() with CKA_ENCAPSULATE / CKA_DECAPSULATE)
// and from the KEM key actually used.
TEST_F(SoftokenFipsObjectTest, MlKemEncapsulateDecapsulateIsFips) {
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  // ML-KEM-768 key pair generation is FIPS approved with the standard
  // CKM_ML_KEM_KEY_PAIR_GEN mechanism.
  //
  // The private key must be generated sensitive (the final PR_TRUE): in FIPS
  // mode FC_GenerateKeyPair() rejects a private-key template that asks for
  // CKA_SENSITIVE=FALSE.
  CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_768;
  SECKEYPublicKey *pubRaw = nullptr;
  ScopedSECKEYPrivateKey priv(
      PK11_GenerateKeyPair(slot.get(), CKM_ML_KEM_KEY_PAIR_GEN, &paramSet,
                           &pubRaw, PR_FALSE, PR_TRUE, nullptr));
  ScopedSECKEYPublicKey pub(pubRaw);
  ASSERT_TRUE(priv) << "keygen failed: " << PORT_ErrorToName(PORT_GetError());
  ASSERT_TRUE(pub);

  // Precondition: the generated key pair itself is FIPS approved. If this
  // fails, the problem is in key-pair-generation indication rather than in the
  // encapsulate/decapsulate indicator under test.
  ASSERT_EQ(PR_TRUE, PK11_ObjectGetFIPSStatus(PK11_TypePrivKey, priv.get()));
  ASSERT_EQ(PR_TRUE, PK11_ObjectGetFIPSStatus(PK11_TypePubKey, pub.get()));

  // Encapsulate: the shared secret must be FIPS approved. The target mechanism
  // (CKM_HKDF_DERIVE) is only the type stamped on the output key and does not
  // affect the indicator.
  PK11SymKey *encSecretRaw = nullptr;
  SECItem *ciphertextRaw = nullptr;
  ASSERT_EQ(SECSuccess,
            PK11_Encapsulate(pub.get(), CKM_HKDF_DERIVE, PK11_ATTR_SESSION,
                             CKF_DERIVE, &encSecretRaw, &ciphertextRaw));
  ScopedPK11SymKey encSecret(encSecretRaw);
  ScopedSECItem ciphertext(ciphertextRaw);
  ASSERT_TRUE(encSecret);
  ASSERT_TRUE(ciphertext);

  EXPECT_EQ(PR_TRUE,
            PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, encSecret.get()));

  // Decapsulate: the recovered shared secret must also be FIPS approved.
  PK11SymKey *decSecretRaw = nullptr;
  ASSERT_EQ(SECSuccess,
            PK11_Decapsulate(priv.get(), ciphertext.get(), CKM_HKDF_DERIVE,
                             PK11_ATTR_SESSION, CKF_DERIVE, &decSecretRaw));
  ScopedPK11SymKey decSecret(decSecretRaw);
  ASSERT_TRUE(decSecret);

  EXPECT_EQ(PR_TRUE,
            PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, decSecret.get()));
}

// Replay of the TLS 1.3 key schedule as libssl drives it through PKCS #11
// (tls13con.c / tls13hkdf.c), for the key exchange groups below. The FIPS
// indicator is recorded after every step so the point at which a non-approved
// component taints (or fails to taint) the schedule is visible. The test
// asserts on the AES-GCM message contexts built from both the client handshake
// traffic key and the client application traffic key. The latter is what
// ssl_isFIPS() (and so SSLChannelInfo.isFIPS) reports once the handshake is
// complete, and is derived via the master secret extract, which must not
// re-approve a schedule whose handshake secret was non-approved.
enum class Tls13Group {
  kSecp256r1,         // ECDHE P-256 alone (approved control)
  kX25519,            // ECDHE X25519 alone
  kSecp256r1Mlkem768, // hybrid, ECDH secret first
  kMlkem768X25519,    // hybrid, ML-KEM secret first
  kX25519FirstMlkem,  // negative: plain concatenation, X25519 secret first
  kSecp384r1Mlkem1024, // hybrid, P-384 ECDH secret first, ML-KEM-1024
  kConcatSecp256r1Mlkem768, // negative: plain concatenation in the
                            // secp256r1mlkem768 order
  kMlkem1024,               // standalone ML-KEM-1024, no (EC)DH component
  kMlkem768,                // standalone ML-KEM-768, no (EC)DH component
};

struct Tls13FipsCase {
  Tls13Group group;
  const char *name;
  PRBool expectFips;
};

static std::ostream &operator<<(std::ostream &os, const Tls13FipsCase &c) {
  return os << c.name;
}

static void GenEcKeyPair(PK11SlotInfo *slot, SECOidTag curve,
                         ScopedSECKEYPrivateKey &priv, ScopedSECKEYPublicKey &pub,
                         CK_MECHANISM_TYPE mech = CKM_EC_KEY_PAIR_GEN) {
  SECOidData *oid = SECOID_FindOIDByTag(curve);
  ASSERT_TRUE(oid);
  std::vector<uint8_t> buf(2 + oid->oid.len);
  buf[0] = SEC_ASN1_OBJECT_ID;
  buf[1] = oid->oid.len;
  memcpy(buf.data() + 2, oid->oid.data, oid->oid.len);
  SECItem ecParams = {siBuffer, buf.data(), (unsigned)buf.size()};
  SECKEYPublicKey *pubRaw = nullptr;
  // FIPS-mode libssl uses SECKEY_CreateECPrivateKey -> CKM_EC_KEY_PAIR_GEN.
  priv.reset(PK11_GenerateKeyPair(slot, mech, &ecParams,
                                  &pubRaw, PR_FALSE, PR_TRUE, nullptr));
  pub.reset(pubRaw);
  ASSERT_TRUE(priv) << PORT_ErrorToName(PORT_GetError());
  ASSERT_TRUE(pub);
}

class SoftokenFipsTls13Test
    : public SoftokenFipsObjectTest,
      public ::testing::WithParamInterface<Tls13FipsCase> {
 protected:
  static PRBool Fips(PK11SymKey *k) {
    return PK11_ObjectGetFIPSStatus(PK11_TypeSymKey, k);
  }

  // tls13_HkdfExtract(): salt is a key handle (or NULL), ikm is the base key.
  static PK11SymKey *Extract(PK11SymKey *salt, PK11SymKey *ikm) {
    CK_HKDF_PARAMS params = {};
    params.bExtract = CK_TRUE;
    params.bExpand = CK_FALSE;
    params.prfHashMechanism = CKM_SHA256;
    if (salt) {
      params.ulSaltType = CKF_HKDF_SALT_KEY;
      params.hSaltKey = PK11_GetSymKeyHandle(salt);
    } else {
      params.ulSaltType = CKF_HKDF_SALT_NULL;
      params.hSaltKey = CK_INVALID_HANDLE;
    }
    SECItem p = {siBuffer, (unsigned char *)&params, sizeof(params)};
    return PK11_Derive(ikm, CKM_HKDF_DERIVE, &p, CKM_HKDF_DERIVE, CKA_DERIVE,
                       0);
  }

  // tls13_HkdfExpandLabelGeneral() with the "tls13 " prefix.
  static PK11SymKey *ExpandLabel(PK11SymKey *prk, const char *label,
                                 const uint8_t *hash, unsigned hashLen,
                                 CK_MECHANISM_TYPE target, unsigned keySize) {
    std::vector<uint8_t> info;
    std::string full = std::string("tls13 ") + label;
    info.push_back(keySize >> 8);
    info.push_back(keySize & 0xff);
    info.push_back(full.size());
    info.insert(info.end(), full.begin(), full.end());
    info.push_back(hashLen);
    info.insert(info.end(), hash, hash + hashLen);

    CK_HKDF_PARAMS params = {};
    params.bExtract = CK_FALSE;
    params.bExpand = CK_TRUE;
    params.prfHashMechanism = CKM_SHA256;
    params.pInfo = info.data();
    params.ulInfoLen = info.size();
    SECItem p = {siBuffer, (unsigned char *)&params, sizeof(params)};
    return PK11_DeriveWithFlags(prk, CKM_HKDF_DERIVE, &p, target, CKA_DERIVE,
                                keySize, CKF_SIGN | CKF_VERIFY);
  }

};

TEST_P(SoftokenFipsTls13Test, KeyScheduleIndicator) {
  const Tls13FipsCase &tc = GetParam();
  ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
  ASSERT_TRUE(slot);

  bool hasEc = tc.group != Tls13Group::kMlkem1024 &&
               tc.group != Tls13Group::kMlkem768;
  bool hasKem = tc.group == Tls13Group::kSecp256r1Mlkem768 ||
                tc.group == Tls13Group::kMlkem768X25519 ||
                tc.group == Tls13Group::kX25519FirstMlkem ||
                tc.group == Tls13Group::kSecp384r1Mlkem1024 ||
                tc.group == Tls13Group::kConcatSecp256r1Mlkem768 ||
                tc.group == Tls13Group::kMlkem1024 ||
                tc.group == Tls13Group::kMlkem768;
  SECOidTag curve = SEC_OID_SECG_EC_SECP256R1;
  if (tc.group == Tls13Group::kX25519 ||
      tc.group == Tls13Group::kMlkem768X25519 ||
      tc.group == Tls13Group::kX25519FirstMlkem) {
    curve = SEC_OID_CURVE25519;
  } else if (tc.group == Tls13Group::kSecp384r1Mlkem1024) {
    curve = SEC_OID_SECG_EC_SECP384R1;
  }
  CK_ML_KEM_PARAMETER_SET_TYPE paramSet =
      (tc.group == Tls13Group::kSecp384r1Mlkem1024 ||
       tc.group == Tls13Group::kMlkem1024)
          ? CKP_ML_KEM_1024
          : CKP_ML_KEM_768;

  // Early secret: HKDF-Extract(0, 0) with a zero data key, then
  // Derive-Secret(., "derived", "").
  static const uint8_t zeros[32] = {0};
  SECItem zeroItem = {siBuffer, const_cast<uint8_t *>(zeros), sizeof(zeros)};
  ScopedPK11SymKey zeroKey(PK11_ImportDataKey(
      slot.get(), CKM_HKDF_DERIVE, PK11_OriginUnwrap, CKA_DERIVE, &zeroItem,
      nullptr));
  ASSERT_TRUE(zeroKey);
  ScopedPK11SymKey early(Extract(nullptr, zeroKey.get()));
  ASSERT_TRUE(early);
  uint8_t emptyHash[32];
  ASSERT_EQ(SECSuccess, PK11_HashBuf(SEC_OID_SHA256, emptyHash,
                                     (const unsigned char *)"", 0));
  ScopedPK11SymKey derived(ExpandLabel(early.get(), "derived", emptyHash, 32,
                                       CKM_HKDF_DERIVE, 32));
  ASSERT_TRUE(derived);
  std::cerr << tc.name << ": early=" << Fips(early.get())
            << " derived=" << Fips(derived.get()) << std::endl;
  // The schedule up to here does not depend on the group. Note that the early
  // and derived secrets are expected to be non-approved: sftk_HKDF() only
  // approves an extract whose base key is an approved key-agreement output, or
  // a zero CKO_DATA key with an approved HKDF-expand salt, and a NULL salt is
  // neither. The handshake secret regains approval from an approved (EC)DHE
  // base key; the salt key's own indicator is not consulted there.

  // (EC)DHE component, as tls13_HandleKeyShare() does it.
  ScopedPK11SymKey dhe;
  if (hasEc) {
    ScopedSECKEYPrivateKey cPriv, sPriv;
    ScopedSECKEYPublicKey cPub, sPub;
    GenEcKeyPair(slot.get(), curve, cPriv, cPub);
    GenEcKeyPair(slot.get(), curve, sPriv, sPub);
    std::cerr << tc.name << ": ecKeyPair=" <<
        PK11_ObjectGetFIPSStatus(PK11_TypePrivKey, sPriv.get()) << std::endl;
    dhe.reset(PK11_PubDeriveWithKDF(sPriv.get(), cPub.get(), PR_FALSE, nullptr,
                                    nullptr, CKM_ECDH1_DERIVE, CKM_HKDF_DERIVE,
                                    CKA_DERIVE, 0, CKD_NULL, nullptr,
                                    nullptr));
    ASSERT_TRUE(dhe) << PORT_ErrorToName(PORT_GetError());
    std::cerr << tc.name << ": ecdh=" << Fips(dhe.get()) << std::endl;
  }

  // ML-KEM component, as tls13_HandleKEMKey() (server, encapsulate) does it.
  ScopedPK11SymKey kem;
  if (hasKem) {
    SECKEYPublicKey *pubRaw = nullptr;
    ScopedSECKEYPrivateKey priv(
        PK11_GenerateKeyPair(slot.get(), CKM_ML_KEM_KEY_PAIR_GEN, &paramSet,
                             &pubRaw, PR_FALSE, PR_TRUE, nullptr));
    ScopedSECKEYPublicKey pub(pubRaw);
    ASSERT_TRUE(priv);
    PK11SymKey *kemRaw = nullptr;
    SECItem *ctRaw = nullptr;
    ASSERT_EQ(SECSuccess,
              PK11_Encapsulate(pub.get(), CKM_HKDF_DERIVE, PK11_ATTR_SESSION,
                               CKF_DERIVE, &kemRaw, &ctRaw));
    kem.reset(kemRaw);
    ScopedSECItem ct(ctRaw);
    std::cerr << tc.name << ": mlkem=" << Fips(kem.get()) << std::endl;
  }

  // Combine, as tls13_CombineHybridSecrets() does for
  // tls13_HandleClientKeyShare() / tls13_HandleServerKeyShare().
  ScopedPK11SymKey shared;
  switch (tc.group) {
    case Tls13Group::kSecp256r1:
    case Tls13Group::kX25519:
      shared.reset(PK11_ReferenceSymKey(dhe.get()));
      break;
    case Tls13Group::kMlkem1024:
    case Tls13Group::kMlkem768:
      shared.reset(PK11_ReferenceSymKey(kem.get()));
      break;
    case Tls13Group::kSecp256r1Mlkem768:
      shared.reset(HybridCombine(kem.get(), dhe.get(),
                                 CK_NSS_HYBRID_SECP256R1_MLKEM768));
      break;
    case Tls13Group::kSecp384r1Mlkem1024:
      shared.reset(HybridCombine(kem.get(), dhe.get(),
                                 CK_NSS_HYBRID_SECP384R1_MLKEM1024));
      break;
    case Tls13Group::kMlkem768X25519:
      shared.reset(HybridCombine(kem.get(), dhe.get(),
                                 CK_NSS_HYBRID_X25519_MLKEM768));
      break;
    // Plain concatenation is not the approved hybrid KEM combiner.
    case Tls13Group::kX25519FirstMlkem:
    case Tls13Group::kConcatSecp256r1Mlkem768:
      shared.reset(PK11_ConcatSymKeys(dhe.get(), kem.get(), CKM_HKDF_DERIVE,
                                      CKA_DERIVE));
      break;
  }
  ASSERT_TRUE(shared);
  std::cerr << tc.name << ": sharedSecret=" << Fips(shared.get())
            << std::endl;

  // Handshake Secret = HKDF-Extract(derived, shared).
  ScopedPK11SymKey hs(Extract(derived.get(), shared.get()));
  ASSERT_TRUE(hs);
  // Client handshake traffic secret and its AES-128-GCM write key.
  uint8_t transcript[32];
  memset(transcript, 0x5a, sizeof(transcript));
  ScopedPK11SymKey chts(ExpandLabel(hs.get(), "c hs traffic", transcript, 32,
                                    CKM_HKDF_DERIVE, 32));
  ASSERT_TRUE(chts);
  ScopedPK11SymKey trafficKey(
      ExpandLabel(chts.get(), "key", nullptr, 0, CKM_AES_GCM, 16));
  ASSERT_TRUE(trafficKey);
  SECItem iv = {siBuffer, nullptr, 0};
  ScopedPK11Context ctx(PK11_CreateContextBySymKey(
      CKM_AES_GCM, CKA_NSS_MESSAGE | CKA_ENCRYPT, trafficKey.get(), &iv));
  ASSERT_TRUE(ctx);
  PRBool ctxFips = PK11_ContextGetFIPSStatus(ctx.get());
  std::cerr << tc.name << ": handshakeSecret=" << Fips(hs.get())
            << " cHsTraffic=" << Fips(chts.get())
            << " trafficKey=" << Fips(trafficKey.get())
            << " gcmContext=" << ctxFips << std::endl;
  EXPECT_EQ(tc.expectFips, ctxFips);

  // Master Secret = HKDF-Extract(Derive-Secret(hs, "derived", ""), 0), as in
  // tls13_ComputeHandshakeSecrets(). The application traffic keys come from
  // here, and they are what ssl_isFIPS() / SSLChannelInfo.isFIPS report once
  // the handshake is complete.
  ScopedPK11SymKey derived2(ExpandLabel(hs.get(), "derived", emptyHash, 32,
                                        CKM_HKDF_DERIVE, 32));
  ASSERT_TRUE(derived2);
  ScopedPK11SymKey zeroKey2(PK11_ImportDataKey(
      slot.get(), CKM_HKDF_DERIVE, PK11_OriginUnwrap, CKA_DERIVE, &zeroItem,
      nullptr));
  ASSERT_TRUE(zeroKey2);
  ScopedPK11SymKey master(Extract(derived2.get(), zeroKey2.get()));
  ASSERT_TRUE(master);
  ScopedPK11SymKey cats(ExpandLabel(master.get(), "c ap traffic", transcript,
                                    32, CKM_HKDF_DERIVE, 32));
  ASSERT_TRUE(cats);
  ScopedPK11SymKey appKey(
      ExpandLabel(cats.get(), "key", nullptr, 0, CKM_AES_GCM, 16));
  ASSERT_TRUE(appKey);
  ScopedPK11Context appCtx(PK11_CreateContextBySymKey(
      CKM_AES_GCM, CKA_NSS_MESSAGE | CKA_ENCRYPT, appKey.get(), &iv));
  ASSERT_TRUE(appCtx);
  PRBool appCtxFips = PK11_ContextGetFIPSStatus(appCtx.get());
  std::cerr << tc.name << ": derived2=" << Fips(derived2.get())
            << " zeroKey=" << Fips(zeroKey2.get())
            << " master=" << Fips(master.get())
            << " cApTraffic=" << Fips(cats.get())
            << " appKey=" << Fips(appKey.get())
            << " appGcmContext=" << appCtxFips << std::endl;
  EXPECT_EQ(tc.expectFips, appCtxFips);
}

// P-256 is approved; X25519 alone is not. The hybrids are approved when the
// module combines the secrets with CKM_NSS_HYBRID_KEM_COMBINE (IG D.S
// Scenario 2), but not when the caller concatenates them itself.
static const Tls13FipsCase kTls13FipsCases[] = {
    {Tls13Group::kSecp256r1, "secp256r1", PR_TRUE},
    {Tls13Group::kX25519, "x25519", PR_FALSE},
    {Tls13Group::kSecp256r1Mlkem768, "secp256r1mlkem768", PR_TRUE},
    {Tls13Group::kMlkem768X25519, "mlkem768x25519", PR_TRUE},
    {Tls13Group::kSecp384r1Mlkem1024, "secp384r1mlkem1024", PR_TRUE},
    // Not a TLS group, and plain concatenation.
    {Tls13Group::kX25519FirstMlkem, "x25519_then_mlkem768", PR_FALSE},
    // The secp256r1mlkem768 order, but plain concatenation.
    {Tls13Group::kConcatSecp256r1Mlkem768, "concat_secp256r1mlkem768",
     PR_FALSE},
    // Standalone ML-KEM: the approved KEM secret is used directly.
    {Tls13Group::kMlkem1024, "mlkem1024", PR_TRUE},
    {Tls13Group::kMlkem768, "mlkem768", PR_TRUE},
};

INSTANTIATE_TEST_SUITE_P(Tls13Groups, SoftokenFipsTls13Test,
                         ::testing::ValuesIn(kTls13FipsCases));

// Ed25519 (CKM_EDDSA) is not in the FIPS algorithm table, so key generation
// and signing are non-approved. ECDSA P-256 is the approved control that
// shows the same harness can report PR_TRUE.
class SoftokenFipsSignTest : public SoftokenFipsObjectTest {
 protected:
  void SignAndCheck(CK_MECHANISM_TYPE kpg, SECOidTag curve,
                    CK_MECHANISM_TYPE signMech, PRBool expect) {
    ScopedPK11SlotInfo slot(PK11_GetInternalSlot());
    ASSERT_TRUE(slot);
    ScopedSECKEYPrivateKey priv;
    ScopedSECKEYPublicKey pub;
    GenEcKeyPair(slot.get(), curve, priv, pub, kpg);
    ASSERT_TRUE(priv);
    EXPECT_EQ(expect, PK11_ObjectGetFIPSStatus(PK11_TypePrivKey, priv.get()));

    uint8_t data[32] = {1, 2, 3};
    SECItem dataItem = {siBuffer, data, sizeof(data)};
    uint8_t sigBuf[256];
    SECItem sig = {siBuffer, sigBuf,
                   (unsigned)PK11_SignatureLen(priv.get())};
    ASSERT_EQ(SECSuccess, PK11_SignWithMechanism(priv.get(), signMech, nullptr,
                                                 &sig, &dataItem))
        << PORT_ErrorToName(PORT_GetError());
    EXPECT_EQ(expect, PK11_SlotGetLastFIPSStatus(slot.get()));
  }
};

TEST_F(SoftokenFipsSignTest, Ed25519StandaloneNotFips) {
  SignAndCheck(CKM_EC_EDWARDS_KEY_PAIR_GEN, SEC_OID_ED25519_PUBLIC_KEY,
               CKM_EDDSA, PR_FALSE);
}

TEST_F(SoftokenFipsSignTest, EcdsaP256IsFips) {
  SignAndCheck(CKM_EC_KEY_PAIR_GEN, SEC_OID_SECG_EC_SECP256R1,
               CKM_ECDSA_SHA256, PR_TRUE);
}

// NSC_EncapsulateKey / NSC_DecapsulateKey must update the session's "last
// operation" FIPS indicator (CKT_NSS_SESSION_LAST_CHECK), not just the FIPS
// state of the resulting shared-secret key object. Each KEM test first runs a
// digest whose approval state is the opposite of the KEM that follows (SHA-256
// approved, SHA-1 not), so a stale indicator left over from the digest is
// detected.
//
// The PK11 KEM wrappers run on the shared secret's own session, which no
// public PK11 call queries, so these tests drive the session directly through
// the module's PKCS #11 3.2 function list (C_EncapsulateKey /
// C_DecapsulateKey, the path PK11_Encapsulate() takes; the FIPS token does not
// export the "Vendor NSS KEM Interface") and the module's FIPS indicator
// function. Both CKM_ML_KEM and the vendor CKM_NSS_ML_KEM are
// approved for encapsulate/decapsulate in fips_algorithms.h, so the
// non-approved KEM operations use a key pair from the vendor
// CKM_NSS_ML_KEM_KEY_PAIR_GEN, which is not approved (no pairwise consistency
// check). A KEM operation on a non-approved key is itself non-approved.
class SoftokenFipsKemSessionTest : public SoftokenFipsObjectTest {
 protected:
  static const size_t kMlKem768CiphertextLen = 1088;

  virtual void SetUp() {
    SoftokenFipsObjectTest::SetUp();
    slot_.reset(PK11_GetInternalSlot());
    ASSERT_TRUE(slot_);
    SECMODModule *mod = PK11_GetModule(slot_.get());
    ASSERT_TRUE(mod);
    fipsIndicator_ = mod->fipsIndicator;
    ASSERT_TRUE(fipsIndicator_);
    CK_FUNCTION_LIST_3_0_PTR funcs30 =
        static_cast<CK_FUNCTION_LIST_3_0_PTR>(mod->functionList);
    ASSERT_TRUE(funcs30);

    CK_INTERFACE_PTR iface = nullptr;
    CK_VERSION version = {3, 2};
    ASSERT_EQ(CKR_OK, funcs30->C_GetInterface((CK_UTF8CHAR_PTR) "PKCS 11",
                                              &version, &iface, 0));
    funcs_ = static_cast<CK_FUNCTION_LIST_3_2_PTR>(iface->pFunctionList);
    ASSERT_TRUE(funcs_);

    ASSERT_EQ(CKR_OK,
              funcs_->C_OpenSession(PK11_GetSlotID(slot_.get()),
                                    CKF_SERIAL_SESSION | CKF_RW_SESSION,
                                    nullptr, nullptr, &session_));

    CK_ML_KEM_PARAMETER_SET_TYPE paramSet = CKP_ML_KEM_768;
    SECKEYPublicKey *pubRaw = nullptr;
    priv_.reset(PK11_GenerateKeyPair(slot_.get(), CKM_ML_KEM_KEY_PAIR_GEN,
                                     &paramSet, &pubRaw, PR_FALSE, PR_TRUE,
                                     nullptr));
    pub_.reset(pubRaw);
    ASSERT_TRUE(priv_) << PORT_ErrorToName(PORT_GetError());
    ASSERT_TRUE(pub_);

    pubRaw = nullptr;
    nssPriv_.reset(PK11_GenerateKeyPair(slot_.get(),
                                        CKM_NSS_ML_KEM_KEY_PAIR_GEN, &paramSet,
                                        &pubRaw, PR_FALSE, PR_TRUE, nullptr));
    nssPub_.reset(pubRaw);
    ASSERT_TRUE(nssPriv_) << PORT_ErrorToName(PORT_GetError());
    ASSERT_TRUE(nssPub_);
    // Precondition: the vendor key pair is non-approved, the standard one is.
    ASSERT_EQ(PR_FALSE,
              PK11_ObjectGetFIPSStatus(PK11_TypePrivKey, nssPriv_.get()));
    ASSERT_EQ(PR_FALSE,
              PK11_ObjectGetFIPSStatus(PK11_TypePubKey, nssPub_.get()));
    ASSERT_EQ(PR_TRUE, PK11_ObjectGetFIPSStatus(PK11_TypePrivKey, priv_.get()));
    ASSERT_EQ(PR_TRUE, PK11_ObjectGetFIPSStatus(PK11_TypePubKey, pub_.get()));
  }

  virtual void TearDown() {
    if (funcs_ && session_ != CK_INVALID_HANDLE) {
      funcs_->C_CloseSession(session_);
    }
    nssPriv_.reset();
    nssPub_.reset();
    priv_.reset();
    pub_.reset();
    slot_.reset();
    SoftokenFipsObjectTest::TearDown();
  }

  CK_ULONG LastOpState() {
    CK_ULONG state = CKS_NSS_UNINITIALIZED;
    EXPECT_EQ(CKR_OK, fipsIndicator_(session_, CK_INVALID_HANDLE,
                                     CKT_NSS_SESSION_LAST_CHECK, &state));
    return state;
  }

  CK_ULONG KeyState(CK_OBJECT_HANDLE key) {
    CK_ULONG state = CKS_NSS_UNINITIALIZED;
    EXPECT_EQ(CKR_OK, fipsIndicator_(session_, key, CKT_NSS_OBJECT_CHECK,
                                     &state));
    return state;
  }

  // SHA-256 is approved; SHA-1 is not.
  void Digest(CK_MECHANISM_TYPE type) {
    CK_MECHANISM mech = {type, nullptr, 0};
    uint8_t in[16] = {0};
    uint8_t out[64];
    CK_ULONG outLen = sizeof(out);
    ASSERT_EQ(CKR_OK, funcs_->C_DigestInit(session_, &mech));
    ASSERT_EQ(CKR_OK, funcs_->C_Digest(session_, in, sizeof(in), out, &outLen));
  }

  CK_RV Encapsulate(CK_MECHANISM_TYPE type, uint8_t *ct, CK_ULONG *ctLen,
                    CK_OBJECT_HANDLE *key, SECKEYPublicKey *pub = nullptr) {
    CK_MECHANISM mech = {type, nullptr, 0};
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE keyType = CKK_GENERIC_SECRET;
    CK_BBOOL ckTrue = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {{CKA_CLASS, &cls, sizeof(cls)},
                           {CKA_KEY_TYPE, &keyType, sizeof(keyType)},
                           {CKA_DERIVE, &ckTrue, sizeof(ckTrue)}};
    if (!pub) {
      pub = pub_.get();
    }
    return funcs_->C_EncapsulateKey(session_, &mech, pub->pkcs11ID, tmpl,
                                    PR_ARRAY_SIZE(tmpl), ct, ctLen, key);
  }

  CK_RV Decapsulate(CK_MECHANISM_TYPE type, uint8_t *ct, CK_ULONG ctLen,
                    CK_OBJECT_HANDLE *key, SECKEYPrivateKey *priv = nullptr) {
    CK_MECHANISM mech = {type, nullptr, 0};
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE keyType = CKK_GENERIC_SECRET;
    CK_BBOOL ckTrue = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {{CKA_CLASS, &cls, sizeof(cls)},
                           {CKA_KEY_TYPE, &keyType, sizeof(keyType)},
                           {CKA_DERIVE, &ckTrue, sizeof(ckTrue)}};
    if (!priv) {
      priv = priv_.get();
    }
    return funcs_->C_DecapsulateKey(session_, &mech, priv->pkcs11ID, tmpl,
                                    PR_ARRAY_SIZE(tmpl), ct, ctLen, key);
  }

  ScopedPK11SlotInfo slot_;
  ScopedSECKEYPrivateKey priv_;
  ScopedSECKEYPublicKey pub_;
  // From CKM_NSS_ML_KEM_KEY_PAIR_GEN, so non-approved.
  ScopedSECKEYPrivateKey nssPriv_;
  ScopedSECKEYPublicKey nssPub_;
  CK_FUNCTION_LIST_3_2_PTR funcs_ = nullptr;
  CK_NSS_GetFIPSStatus fipsIndicator_ = nullptr;
  CK_SESSION_HANDLE session_ = CK_INVALID_HANDLE;
};

// Approved digest, then an encapsulation with a non-approved key: the session
// must not keep reporting the digest's approved state.
TEST_F(SoftokenFipsKemSessionTest, NonApprovedEncapsulateAfterApproved) {
  Digest(CKM_SHA256);
  ASSERT_EQ(CKS_NSS_FIPS_OK, LastOpState());

  uint8_t ct[kMlKem768CiphertextLen];
  CK_ULONG ctLen = sizeof(ct);
  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK, Encapsulate(CKM_ML_KEM, ct, &ctLen, &key, nssPub_.get()));
  EXPECT_EQ(CKS_NSS_FIPS_NOT_OK, KeyState(key));
  EXPECT_EQ(CKS_NSS_FIPS_NOT_OK, LastOpState());
}

TEST_F(SoftokenFipsKemSessionTest, NonApprovedDecapsulateAfterApproved) {
  uint8_t ct[kMlKem768CiphertextLen];
  CK_ULONG ctLen = sizeof(ct);
  CK_OBJECT_HANDLE encKey = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK,
            Encapsulate(CKM_ML_KEM, ct, &ctLen, &encKey, nssPub_.get()));

  Digest(CKM_SHA256);
  ASSERT_EQ(CKS_NSS_FIPS_OK, LastOpState());

  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK, Decapsulate(CKM_ML_KEM, ct, ctLen, &key, nssPriv_.get()));
  EXPECT_EQ(CKS_NSS_FIPS_NOT_OK, KeyState(key));
  EXPECT_EQ(CKS_NSS_FIPS_NOT_OK, LastOpState());
}

// Non-approved digest, then a CKM_NSS_ML_KEM encapsulation, which
// fips_algorithms.h lists as approved: the session must report it approved.
TEST_F(SoftokenFipsKemSessionTest, NssMlKemEncapsulateIsApproved) {
  Digest(CKM_SHA_1);
  ASSERT_EQ(CKS_NSS_FIPS_NOT_OK, LastOpState());

  uint8_t ct[kMlKem768CiphertextLen];
  CK_ULONG ctLen = sizeof(ct);
  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK, Encapsulate(CKM_NSS_ML_KEM, ct, &ctLen, &key));
  EXPECT_EQ(CKS_NSS_FIPS_OK, KeyState(key));
  EXPECT_EQ(CKS_NSS_FIPS_OK, LastOpState());
}

// Non-approved digest, then an approved encapsulation: the session must
// report the encapsulation as approved.
TEST_F(SoftokenFipsKemSessionTest, ApprovedEncapsulateAfterNonApproved) {
  Digest(CKM_SHA_1);
  ASSERT_EQ(CKS_NSS_FIPS_NOT_OK, LastOpState());

  uint8_t ct[kMlKem768CiphertextLen];
  CK_ULONG ctLen = sizeof(ct);
  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK, Encapsulate(CKM_ML_KEM, ct, &ctLen, &key));
  EXPECT_EQ(CKS_NSS_FIPS_OK, KeyState(key));
  EXPECT_EQ(CKS_NSS_FIPS_OK, LastOpState());
}

TEST_F(SoftokenFipsKemSessionTest, NssMlKemDecapsulateIsApproved) {
  uint8_t ct[kMlKem768CiphertextLen];
  CK_ULONG ctLen = sizeof(ct);
  CK_OBJECT_HANDLE encKey = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK, Encapsulate(CKM_ML_KEM, ct, &ctLen, &encKey));

  Digest(CKM_SHA_1);
  ASSERT_EQ(CKS_NSS_FIPS_NOT_OK, LastOpState());

  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK, Decapsulate(CKM_NSS_ML_KEM, ct, ctLen, &key));
  EXPECT_EQ(CKS_NSS_FIPS_OK, KeyState(key));
  EXPECT_EQ(CKS_NSS_FIPS_OK, LastOpState());
}

TEST_F(SoftokenFipsKemSessionTest, ApprovedDecapsulateAfterNonApproved) {
  uint8_t ct[kMlKem768CiphertextLen];
  CK_ULONG ctLen = sizeof(ct);
  CK_OBJECT_HANDLE encKey = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK, Encapsulate(CKM_ML_KEM, ct, &ctLen, &encKey));

  Digest(CKM_SHA_1);
  ASSERT_EQ(CKS_NSS_FIPS_NOT_OK, LastOpState());

  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  ASSERT_EQ(CKR_OK, Decapsulate(CKM_ML_KEM, ct, ctLen, &key));
  EXPECT_EQ(CKS_NSS_FIPS_OK, KeyState(key));
  EXPECT_EQ(CKS_NSS_FIPS_OK, LastOpState());
}

// A ciphertext length query fails (CKR_BUFFER_TOO_SMALL) before any KEM
// operation is performed and must leave the previous operation's indicator
// untouched.
TEST_F(SoftokenFipsKemSessionTest, EncapsulateLengthQueryLeavesIndicator) {
  Digest(CKM_SHA256);
  ASSERT_EQ(CKS_NSS_FIPS_OK, LastOpState());

  CK_ULONG ctLen = 0;
  CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
  EXPECT_EQ(CKR_BUFFER_TOO_SMALL, Encapsulate(CKM_ML_KEM, nullptr, &ctLen, &key));
  EXPECT_EQ(static_cast<CK_ULONG>(kMlKem768CiphertextLen), ctLen);
  EXPECT_EQ(CKS_NSS_FIPS_OK, LastOpState());
}

// CKM_NSS_HYBRID_KEM_COMBINE trusts the key establishment tag on its inputs,
// which relies on their CKA_VALUE being unmodifiable. That only holds for
// CKO_SECRET_KEY: an ML-KEM shared secret created as CKO_DATA keeps the tag
// but its value can be replaced, with C_SetAttributeValue or with
// C_CopyObject and a new value. The combiner must refuse such inputs, or an
// "approved" hybrid could combine an approved ECDH secret with arbitrary data.
TEST_F(SoftokenFipsKemSessionTest, HybridCombineRefusesDataObjectKemSecret) {
  // The classical component: a P-256 ECDH secret (always CKO_SECRET_KEY).
  ScopedSECKEYPrivateKey cPriv, sPriv;
  ScopedSECKEYPublicKey cPub, sPub;
  ASSERT_NO_FATAL_FAILURE(
      GenEcKeyPair(slot_.get(), SEC_OID_SECG_EC_SECP256R1, cPriv, cPub));
  ASSERT_NO_FATAL_FAILURE(
      GenEcKeyPair(slot_.get(), SEC_OID_SECG_EC_SECP256R1, sPriv, sPub));
  ScopedPK11SymKey dhe(PK11_PubDeriveWithKDF(
      sPriv.get(), cPub.get(), PR_FALSE, nullptr, nullptr, CKM_ECDH1_DERIVE,
      CKM_HKDF_DERIVE, CKA_DERIVE, 0, CKD_NULL, nullptr, nullptr));
  ASSERT_TRUE(dhe) << PORT_ErrorToName(PORT_GetError());

  CK_NSS_HYBRID_KEM_COMBINE_PARAMS params = {};
  params.scheme = CK_NSS_HYBRID_SECP256R1_MLKEM768;
  params.hClassicalSecret = PK11_GetSymKeyHandle(dhe.get());
  CK_MECHANISM combineMech = {CKM_NSS_HYBRID_KEM_COMBINE, &params,
                              sizeof(params)};
  CK_OBJECT_CLASS secretClass = CKO_SECRET_KEY;
  CK_KEY_TYPE keyType = CKK_GENERIC_SECRET;
  CK_BBOOL ckTrue = CK_TRUE;
  CK_ATTRIBUTE combineTmpl[] = {{CKA_CLASS, &secretClass, sizeof(secretClass)},
                                {CKA_KEY_TYPE, &keyType, sizeof(keyType)},
                                {CKA_DERIVE, &ckTrue, sizeof(ckTrue)}};
  auto combine = [&](CK_OBJECT_HANDLE kemSecret, CK_OBJECT_HANDLE *out) {
    *out = CK_INVALID_HANDLE;
    return funcs_->C_DeriveKey(session_, &combineMech, kemSecret, combineTmpl,
                               PR_ARRAY_SIZE(combineTmpl), out);
  };

  CK_MECHANISM kemMech = {CKM_ML_KEM, nullptr, 0};
  CK_OBJECT_CLASS dataClass = CKO_DATA;
  CK_ATTRIBUTE dataTmpl[] = {{CKA_CLASS, &dataClass, sizeof(dataClass)}};
  uint8_t ct[kMlKem768CiphertextLen];
  CK_ULONG ctLen;
  uint8_t chosen[32];
  memset(chosen, 0x41, sizeof(chosen));
  CK_ATTRIBUTE newValue[] = {{CKA_VALUE, chosen, sizeof(chosen)}};
  CK_OBJECT_HANDLE combined;

  // Control: the normal CKO_SECRET_KEY output combines and is approved.
  CK_OBJECT_HANDLE kemKey = CK_INVALID_HANDLE;
  ctLen = sizeof(ct);
  ASSERT_EQ(CKR_OK, Encapsulate(CKM_ML_KEM, ct, &ctLen, &kemKey));
  ASSERT_EQ(CKR_OK, combine(kemKey, &combined));
  EXPECT_EQ(CKS_NSS_FIPS_OK, KeyState(combined));

  // The same shared secret created as CKO_DATA, value replaced.
  CK_OBJECT_HANDLE kemData = CK_INVALID_HANDLE;
  ctLen = sizeof(ct);
  ASSERT_EQ(CKR_OK, funcs_->C_EncapsulateKey(session_, &kemMech, pub_->pkcs11ID,
                                             dataTmpl, PR_ARRAY_SIZE(dataTmpl),
                                             ct, &ctLen, &kemData));
  ASSERT_EQ(CKR_OK,
            funcs_->C_SetAttributeValue(session_, kemData, newValue, 1));
  EXPECT_EQ(CKR_KEY_TYPE_INCONSISTENT, combine(kemData, &combined));
  EXPECT_EQ(static_cast<CK_OBJECT_HANDLE>(CK_INVALID_HANDLE), combined);

  // A CKO_DATA copy carrying a new value.
  CK_OBJECT_HANDLE kemData2 = CK_INVALID_HANDLE;
  CK_OBJECT_HANDLE copy = CK_INVALID_HANDLE;
  ctLen = sizeof(ct);
  ASSERT_EQ(CKR_OK, funcs_->C_EncapsulateKey(session_, &kemMech, pub_->pkcs11ID,
                                             dataTmpl, PR_ARRAY_SIZE(dataTmpl),
                                             ct, &ctLen, &kemData2));
  ASSERT_EQ(CKR_OK,
            funcs_->C_CopyObject(session_, kemData2, newValue, 1, &copy));
  EXPECT_EQ(CKR_KEY_TYPE_INCONSISTENT, combine(copy, &combined));
  EXPECT_EQ(static_cast<CK_OBJECT_HANDLE>(CK_INVALID_HANDLE), combined);

  // An unmodified CKO_DATA output is refused as well.
  EXPECT_EQ(CKR_KEY_TYPE_INCONSISTENT, combine(kemData2, &combined));
  EXPECT_EQ(static_cast<CK_OBJECT_HANDLE>(CK_INVALID_HANDLE), combined);
}
#endif

}  // namespace nss_test

int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);

  return RUN_ALL_TESTS();
}

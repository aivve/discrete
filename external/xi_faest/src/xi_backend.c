/* SPDX-License-Identifier: MIT
 * The table of one field backend; compiled once per backend. */
#include <config.h>

#include "field_backend_namespace.h"
#include "xi_fields.h"
#include "xi_qs.h"
#include "vole_hash.h"
#include "leaf_hash.h"

#define STR_(x) #x
#define STR(x) STR_(x)

extern const xi_fields_t FAEST_BACKEND_SYMBOL(xi_fields);
const xi_fields_t FAEST_BACKEND_SYMBOL(xi_fields) = {
    STR(FAEST_FIELD_BACKEND), xi_qs_init,         xi_qs_prove,   xi_qs_verify,  vole_hash,
    vole_hash_verifier,       leaf_hash_128,      leaf_hash_192, leaf_hash_256,
};

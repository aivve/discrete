#include "lazer.h"
#include <limits.h>

static inline void _inc_idx (unsigned int *byte, unsigned int *bit);
static inline void _inc_idx_zero (uint8_t *buf, unsigned int *byte,
                                  unsigned int *bit);
static unsigned int _uencode (uint8_t **byte, unsigned int *bit,
                              const intvec_t v, UNUSED const int_t m,
                              unsigned int mbits);
static unsigned int _udecode (intvec_t v, coder_state_t state,
                              const int_t m, unsigned int mbits);

void
coder_enc_begin (coder_state_t state, uint8_t *out)
{
  state->out = out;
  state->in = NULL;
  state->byte_off = 0;
  state->bit_off = 0;
  state->remaining = 0; state->bounded = 0; state->failed = 0;
}

void
coder_enc_begin_bounded (coder_state_t state, uint8_t *out, size_t capacity)
{
  coder_enc_begin (state, out);
  state->bounded = 1;
  state->remaining = capacity;
  if (out == NULL || capacity > UINT_MAX / 8U) state->failed = 1;
}

/* Never initialize the next byte until it is actually within the output. */
static int
_coder_write_bit (coder_state_t state, unsigned int value)
{
  if (state->failed || state->out == NULL || state->remaining == 0)
    { state->failed = 1; return 0; }
  if (state->bit_off == 0) state->out[0] = 0;
  state->out[0] |= (value & 1U) << state->bit_off;
  if (++state->bit_off == 8) {
    state->bit_off = 0; state->byte_off++;
    state->out++; state->remaining--;
  }
  return 1;
}

static int
_coder_repeat_bit (coder_state_t state, unsigned int bit, uint64_t count)
{
  if (state->failed || count > state->remaining * 8U - state->bit_off)
    { state->failed = 1; return 0; }
  while (count--) if (!_coder_write_bit (state, bit)) return 0;
  return 1;
}

static int
_coder_get_single (coder_state_t state, int_srcptr value, int64_t *out)
{
  unsigned int j;
  for (j = 1; j < value->nlimbs; j++)
    if (value->limbs[j]) { state->failed = 1; return 0; }
  /* The Gaussian/hint encoding is defined on representable signed values. */
  if (value->limbs[0] > INT64_MAX) { state->failed = 1; return 0; }
  *out = int_get_i64 (value); return 1;
}

static void
_coder_enc_ghint_bounded (coder_state_t state, const intvec_t v)
{
  unsigned int i;
  _VEC_FOREACH_ELEM (v, i) {
    int64_t z;
    if (!_coder_get_single (state, intvec_get_elem_src (v, i), &z)) return;
    if (z >= -1 && z <= 1) {
      if (!_coder_write_bit (state, z == -1) || !_coder_write_bit (state, z == 1)) return;
    } else {
      const uint64_t magnitude = z < 0 ? (uint64_t)(-z) : (uint64_t)z;
      const uint64_t zeros = magnitude * 2U - (z > 0 ? 4U : 3U);
      if (!_coder_write_bit (state, 1) || !_coder_write_bit (state, 1)
          || !_coder_repeat_bit (state, 0, zeros) || !_coder_write_bit (state, 1)) return;
    }
  }
}

static void
_coder_enc_grandom_bounded (coder_state_t state, const intvec_t v, unsigned int log2o)
{
  unsigned int i, j;
  if (state->failed || log2o >= sizeof(int64_t) * CHAR_BIT - 2)
    { state->failed = 1; return; }
  const unsigned int width = log2o + 1;
  const int64_t scale = (int64_t)(UINT64_C(1) << width);
  _VEC_FOREACH_ELEM (v, i) {
    int64_t z;
    if (!_coder_get_single (state, intvec_get_elem_src (v, i), &z)) return;
    int64_t low = z % scale, high = z / scale;
    if (low >= scale / 2) { low -= scale; high++; }
    else if (low < -scale / 2) { low += scale; high--; }
    const uint64_t ones = high <= 0 ? (uint64_t)(-high) * 2U : (uint64_t)high * 2U - 1U;
    if (!_coder_repeat_bit (state, 1, ones) || !_coder_write_bit (state, 0)) return;
    const uint64_t tail = (uint64_t)low;
    for (j = 0; j < width; j++) if (!_coder_write_bit (state, (tail >> j) & 1U)) return;
  }
}

void
coder_dec_begin (coder_state_t state, const uint8_t *in)
{
  state->out = NULL;
  state->in = in;
  state->byte_off = 0;
  state->bit_off = 0;
  state->remaining = 0; state->bounded = 0; state->failed = 0;
}


void
coder_dec_begin_bounded (coder_state_t state, const uint8_t *in, size_t size)
{
  coder_dec_begin (state, in);
  state->bounded = 1;
  state->remaining = size;
  /* Retain the existing unsigned bit-offset API without overflowing it. */
  if (in == NULL || size > UINT_MAX / 8U) state->failed = 1;
}

/* A failed bounded read is sticky and never dereferences the exhausted input. */
static int
_coder_read_bit (coder_state_t state, unsigned int *value)
{
  if (state->failed || state->in == NULL
      || (state->bounded && state->remaining == 0))
    { state->failed = 1; return 0; }
  *value = (state->in[0] >> state->bit_off) & 1U;
  if (++state->bit_off == 8)
    {
      state->bit_off = 0;
      state->byte_off++;
      state->in++;
      if (state->bounded) state->remaining--;
    }
  return 1;
}

unsigned int
coder_get_offset (coder_state_t state)
{
  return (state->byte_off << 3) + state->bit_off;
}

void
coder_enc_bytes (coder_state_t state, const uint8_t *bytes,
                 unsigned int nbytes)
{
  if (state->bounded) {
    if (state->failed || state->out == NULL || (bytes == NULL && nbytes)
        || state->bit_off || nbytes > state->remaining)
      { state->failed = 1; return; }
    if (nbytes) memcpy (state->out, bytes, nbytes);
    state->out += nbytes; state->byte_off += nbytes; state->remaining -= nbytes;
    return;
  }
  /* encoding bytes first avoids bit shifting */
  ASSERT_ERR (state->bit_off == 0);

  memcpy (state->out, bytes, nbytes);
  state->byte_off += nbytes;
  state->out += nbytes;
}

void
coder_enc_ghint (coder_state_t state, const intvec_t ghint)
{
  if (state->bounded) { _coder_enc_ghint_bounded (state, ghint); return; }
  int64_t elem;
  unsigned int i, j, _bit;
  unsigned int nbytes = 0;
  uint8_t *_byte;

  ASSERT_ERR (state->out != NULL);
  ASSERT_ERR (state->in == NULL);

  _byte = state->out;
  _bit = state->bit_off;

  /* zero unset bits in first byte */
  _byte[0] &= ~((uint8_t)(~0) << _bit);

  _VEC_FOREACH_ELEM (ghint, i)
  {
    elem = int_get_i64 (intvec_get_elem_src (ghint, i));
    if (elem == 0)
      {
        _inc_idx_zero (_byte, &nbytes, &_bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
      }
    else if (elem == 1)
      {
        _inc_idx_zero (_byte, &nbytes, &_bit);
        _byte[nbytes] |= (1 << _bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
      }
    else if (elem == -1)
      {
        _byte[nbytes] |= (1 << _bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
      }
    else if (elem >= 2)
      {
        _byte[nbytes] |= (1 << _bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
        _byte[nbytes] |= (1 << _bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
        for (j = 0; j < 2 * elem - 4; j++)
          {
            _inc_idx_zero (_byte, &nbytes, &_bit);
          }
        _byte[nbytes] |= (1 << _bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
      }
    else
      {
        _byte[nbytes] |= (1 << _bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
        _byte[nbytes] |= (1 << _bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
        for (j = 0; j < 2 * (-elem) - 3; j++)
          {
            _inc_idx_zero (_byte, &nbytes, &_bit);
          }
        _byte[nbytes] |= (1 << _bit);
        _inc_idx_zero (_byte, &nbytes, &_bit);
      }
  }

  state->byte_off += nbytes;
  state->bit_off = _bit;
  state->out += nbytes;
}

void
coder_dec_ghint (coder_state_t state, intvec_t ghint)
{
  unsigned int i, bit0, bit1;
  _VEC_FOREACH_ELEM (ghint, i)
  {
    int_ptr elem = intvec_get_elem (ghint, i);
    if (!_coder_read_bit (state, &bit0) || !_coder_read_bit (state, &bit1)) return;
    if (bit0 == 0 && bit1 == 0) int_set_i64 (elem, 0);
    else if (bit0 == 0 && bit1 == 1) int_set_i64 (elem, 1);
    else if (bit0 == 1 && bit1 == 0) int_set_i64 (elem, -1);
    else
      {
        int64_t zeros = 0;
        do {
          if (!_coder_read_bit (state, &bit0)) return;
          if (!bit0) {
            if (zeros == INT64_MAX - 4) { state->failed = 1; return; }
            zeros++;
          }
        } while (!bit0);
        int_set_i64 (elem, zeros % 2 == 0 ? (zeros + 4) / 2 : -(zeros + 3) / 2);
      }
  }
}


void
coder_enc_urandom (coder_state_t state, const intvec_t v, const int_t m,
                   unsigned int mbits)
{
  if (state->bounded) {
    unsigned int i, j;
    INT_T (zero, v->nlimbs); int_set_zero (zero);
    if (state->failed || mbits > v->nlimbs * NBITS_LIMB
        || !intvec_ge (v, zero) || !intvec_lt (v, m))
      { state->failed = 1; return; }
    _VEC_FOREACH_ELEM (v, i) {
      int_srcptr elem = intvec_get_elem_src (v, i);
      for (j = mbits; j < v->nlimbs * NBITS_LIMB; j++)
        if ((elem->limbs[j / NBITS_LIMB] >> (j % NBITS_LIMB)) & 1U)
          { state->failed = 1; return; }
      for (j = 0; j < mbits; j++)
        if (!_coder_write_bit (state, (elem->limbs[j / NBITS_LIMB] >> (j % NBITS_LIMB)) & 1U)) return;
    }
    return;
  }
  unsigned int nbits;

  ASSERT_ERR (state->out != NULL);
  ASSERT_ERR (state->in == NULL);

  nbits = _uencode (&(state->out), &(state->bit_off), v, m, mbits);
  state->byte_off += (nbits >> 3);
}

/* clang-format off */
/*
 * for split: z = a*sigma*z1 + z0
 * z0 := z mod a*sigma in [-a*sigma/2, a*sigma/2)
 * z1 := (z-z0)/(a*sigma)
 *
 * a   | weighted avg huff bits | bin bits ceil(log(ao)) | weighted avg bits total | code unitary
 * --------------------------------------------------------------------------------------------
 * 8   |                   1.00 |       3 + ceil(log(o)) | 4.00 + ceil(log(o))     | yes
 * 4   |                   1.07 |       2 + ceil(log(o)) | 3.07 + ceil(log(o))     | yes
 * 2   |                   1.48 |       1 + ceil(log(o)) | 2.48 + ceil(log(o))     | yes
 * 1   |                   2.22 |       0 + ceil(log(o)) | 2.22 + ceil(log(o))     | yes
 * 1/2 |                   3.12 |      -1 + ceil(log(o)) | 2.12 + ceil(log(o))     | outside of [-4,4]
 * 1/4 |                   4.09 |      -2 + ceil(log(o)) | 2.09 + ceil(log(o))     | outside of [-17,17]
 * 1/8 |                   5.09 |      -3 + ceil(log(o)) | 2.09 + ceil(log(o))     | outside of [-70,70]
 *
 * Out sigmas are of the form 1.55*2^log2o, so we chose a = 2/1.55 ~ 1.29.
 * For this 1 < a < 2, the huffman encoding of z1 is unitary, so we dont need
 * to store a table.
 * Moreover, the division by a*sigma = 2/1.55 * 1.55*2^log2o = 2^(log2o+1)
 * is just a right-shift by log2o+1 bits.
 *
 * Assume v is centered and its elements are single-precision.
 */
/* clang-format on */
void
coder_enc_grandom (coder_state_t state, const intvec_t v, unsigned int log2o)
{
  if (state->bounded) { _coder_enc_grandom_bounded (state, v, log2o); return; }
  const unsigned int log2ao = log2o + 1;
  const int64_t ao = (int64_t)(UINT64_C(1) << log2ao);
  unsigned int i, j, nones, _bit;
  unsigned int nbytes = 0;
  int64_t z, z0, z1;
  int_srcptr elem;
  uint8_t *_byte;

  ASSERT_ERR (state->out != NULL);
  ASSERT_ERR (state->in == NULL);
  // XXX ASSERT_ERR (v->nlimbs == 1);

  _byte = state->out;
  _bit = state->bit_off;

  /* zero unset bits in first byte */
  _byte[0] &= ~((uint8_t)(~0) << _bit);

  _VEC_FOREACH_ELEM (v, i)
  {
    elem = intvec_get_elem_src (v, i);
    z = int_get_i64 (elem);

    // XXX
    for (j = 1; j < v->nlimbs; j++)
      {
        ASSERT_ERR (elem->limbs[j] == 0);
      }
    // XXX

    z0 = z - ((z & (~(limb_t)0 << log2ao)));
    // z0 = z - ((z >> log2ao) << log2ao);
    /* from (-a*sigma, a*sigma) to [-a*sigma/2, a*sigma/2) */
    if (z0 >= ao / 2)
      z0 -= ao;
    else if (z0 < -ao / 2)
      z0 += ao;

    z1 = (z - z0) >> log2ao;

    /* z1: unitary encoding */

    nones = (z1 <= 0 ? -2 * z1 : 2 * z1 - 1);
    for (j = 0; j < nones; j++)
      {
        _byte[nbytes] |= (1 << _bit); /* ones */
        _inc_idx_zero (_byte, &nbytes, &_bit);
      }
    _inc_idx_zero (_byte, &nbytes, &_bit); /* final zero */

    /* z0: binary encoding (two's complement) */

    for (j = 0; j < log2ao; j++)
      {
        _byte[nbytes] |= ((z0 & 1) << _bit);

        z0 >>= 1;
        _inc_idx_zero (_byte, &nbytes, &_bit);
      }
  }

  state->byte_off += nbytes;
  state->bit_off = _bit;
  state->out += nbytes;
}

void
coder_dec_grandom (coder_state_t state, intvec_t v, unsigned int log2o)
{
  unsigned int i, j, bit;
  /* The scale and every reconstruction must fit the wire-defined signed 64-bit range. */
  if (state->failed || log2o >= sizeof(int64_t) * CHAR_BIT - 2)
    { state->failed = 1; return; }
  const unsigned int width = log2o + 1;
  const int64_t scale = (int64_t)((uint64_t)1 << width);
  _VEC_FOREACH_ELEM (v, i)
  {
    uint64_t ones = 0, tail = 0;
    do {
      if (!_coder_read_bit (state, &bit)) return;
      if (bit) {
        if (ones >= (uint64_t)INT64_MAX - 1) { state->failed = 1; return; }
        ones++;
      }
    } while (bit);
    const int64_t high = ones % 2 == 0 ? -(int64_t)(ones / 2) : (int64_t)((ones + 1) / 2);
    for (j = 0; j < width; j++) {
      if (!_coder_read_bit (state, &bit)) return;
      tail |= (uint64_t)bit << j;
    }
    /* Subtract the unsigned sign-bit range; no implementation-defined cast
       from an out-of-range unsigned value and no signed shift. */
    const int64_t low = (tail & ((uint64_t)1 << (width - 1)))
        ? (int64_t)(tail - ((uint64_t)1 << (width - 1))) - (scale / 2)
        : (int64_t)tail;
    if (high > INT64_MAX / scale || high < INT64_MIN / scale)
      { state->failed = 1; return; }
    const int64_t product = scale * high;
    if ((low > 0 && product > INT64_MAX - low) || (low < 0 && product < INT64_MIN - low))
      { state->failed = 1; return; }
    int_set_i64 (intvec_get_elem (v, i), product + low);
  }
}


/* Pad with a one. Fill zeros to next byte boundary. */
void
coder_enc_end (coder_state_t state)
{
  if (state->bounded) {
    if (!_coder_write_bit (state, 1)) return;
    while (state->bit_off) if (!_coder_write_bit (state, 0)) return;
    state->out = NULL;
    return;
  }
  unsigned int _bit;
  uint8_t *_byte;

  ASSERT_ERR (state->out != NULL);
  ASSERT_ERR (state->in == NULL);

  _byte = state->out;
  _bit = state->bit_off;

  /* zero unset bits in first byte */
  _byte[0] &= ~((uint8_t)(~0) << _bit);
  _byte[0] |= (1 << _bit);

  /* we are done, so no need to wrap mod 8 and carry to bytes_off */
  state->out = NULL;
  state->bit_off = 0;
  state->byte_off++;
}

int
coder_dec_bytes (coder_state_t state, uint8_t *bytes, unsigned int nbytes)
{
  if (state->failed || state->in == NULL || state->bit_off != 0
      || (state->bounded && (size_t)nbytes > state->remaining)
      || nbytes > UINT_MAX - state->byte_off)
    { state->failed = 1; return 1; }
  memcpy (bytes, state->in, nbytes);
  state->byte_off += nbytes; state->in += nbytes;
  if (state->bounded) state->remaining -= nbytes;
  return 0;
}


int
coder_dec_urandom (coder_state_t state, intvec_t v, const int_t m, unsigned int mbits)
{
  const unsigned int previous_offset = state->byte_off;
  const unsigned int nbits = _udecode (v, state, m, mbits);
  /* Preserve the legacy API's reported offset convention for sub-byte
     uniform chunks. Bounded mode always reports the actual read position. */
  if (!state->bounded) state->byte_off = previous_offset + (nbits >> 3);
  return nbits == 0 ? 1 : 0;
}


/* check padding. */
int
coder_dec_end (coder_state_t state)
{
  if (state->failed || state->in == NULL
      || (state->bounded && state->remaining == 0))
    { state->failed = 1; return 0; }
  const unsigned int bit = state->bit_off;
  const int success = (state->in[0] & ((uint8_t)(~0) << bit)) == ((uint8_t)1 << bit);
  if (success) {
    state->bit_off = 0; state->byte_off++;
    if (state->bounded) state->remaining--;
  } else state->failed = 1;
  state->in = NULL;
  return success;
}


static inline void
_inc_idx (unsigned int *byte, unsigned int *bit)
{
  (*bit)++;
  if (*bit > 7)
    {
      *bit = 0;
      (*byte)++;
    }
}

static inline void
_inc_idx_zero (uint8_t *buf, unsigned int *byte, unsigned int *bit)
{
  (*bit)++;
  if (*bit > 7)
    {
      *bit = 0;
      (*byte)++;
      buf[*byte] = 0;
    }
}

/*
 * Encode vector v uniform in {0,...,m-1}.
 */
static unsigned int
_uencode (uint8_t **byte, unsigned int *bit, const intvec_t v,
          UNUSED const int_t m, unsigned int mbits)
{
  unsigned int i, j, k, _bit, nbits = 0, _mbits;
  unsigned int nbytes = 0;
  int_srcptr elem;
  uint8_t *_byte;
  limb_t limb;

#if ASSERT == ASSERT_ENABLED
  {
    INT_T (zero, v->nlimbs);

    int_set_i64 (zero, 0);

    ASSERT_ERR (*bit <= 7);
    ASSERT_ERR (intvec_ge (v, zero) == 1);
    ASSERT_ERR (intvec_lt (v, m) == 1);
  }
#endif

  _byte = *byte;
  _bit = *bit;

  /* zero unset bits in first byte */
  _byte[0] &= ~((uint8_t)(~0) << _bit);

  _VEC_FOREACH_ELEM (v, i)
  {
    elem = intvec_get_elem_src (v, i);
    _mbits = mbits;

    for (j = 0; j < v->nlimbs; j++)
      {
        limb = elem->limbs[j];

        for (k = 0; k < MIN (NBITS_LIMB, _mbits); k++)
          {
            _byte[nbytes] |= ((limb & 1) << _bit);

            limb >>= 1;
            _inc_idx_zero (_byte, &nbytes, &_bit);
            nbits++;
          }

        _mbits -= k;
        if (_mbits == 0)
          break;
      }
  }

  *byte = _byte + nbytes;
  *bit = _bit;
  return nbits;
}

static unsigned int
_udecode (intvec_t v, coder_state_t state, const int_t m, unsigned int mbits)
{
  unsigned int i, j, k, nbits = 0, left, bit;
  if (state->failed || mbits == 0 || (size_t)mbits > (size_t)v->nlimbs * NBITS_LIMB)
    { state->failed = 1; return 0; }
  _VEC_FOREACH_ELEM (v, i)
  {
    int_ptr elem = intvec_get_elem (v, i);
    left = mbits; elem->neg = 0;
    for (j = 0; j < v->nlimbs; j++) {
      limb_t limb = 0;
      for (k = 0; k < MIN (NBITS_LIMB, left); k++) {
        if (!_coder_read_bit (state, &bit)) return 0;
        limb |= (limb_t)bit << k;
        if (nbits == UINT_MAX) { state->failed = 1; return 0; }
        nbits++;
      }
      left -= k; elem->limbs[j] = limb;
    }
  }
  if (!intvec_lt (v, m)) { state->failed = 1; return 0; }
  return nbits;
}


void
coder_enc_urandom2 (coder_state_t state, poly_t v, const int_t m,
                    unsigned int mbits)
{
  intvec_ptr coeffvec;

  coeffvec = poly_get_coeffvec (v);
  coder_enc_urandom (state, coeffvec, m, mbits);
}

int
coder_dec_urandom2 (coder_state_t state, poly_t v, const int_t m,
                    unsigned int mbits)
{
  intvec_ptr coeffvec;

  coeffvec = poly_get_coeffvec (v);
  return coder_dec_urandom (state, coeffvec, m, mbits);
}

void
coder_enc_grandom2 (coder_state_t state, poly_t v, unsigned int log2o)
{
  intvec_ptr coeffvec;

  coeffvec = poly_get_coeffvec (v);
  coder_enc_grandom (state, coeffvec, log2o);
}

void
coder_enc_ghint2 (coder_state_t state, poly_t ghint)
{
  intvec_ptr coeffvec;

  coeffvec = poly_get_coeffvec (ghint);
  coder_enc_ghint (state, coeffvec);
}

void
coder_dec_grandom2 (coder_state_t state, poly_t v, unsigned int log2o)
{
  intvec_ptr coeffvec;

  coeffvec = poly_get_coeffvec (v);
  coder_dec_grandom (state, coeffvec, log2o);
}

void
coder_dec_ghint2 (coder_state_t state, poly_t ghint)
{
  intvec_ptr coeffvec;

  coeffvec = poly_get_coeffvec (ghint);
  coder_dec_ghint (state, coeffvec);
}

void
coder_enc_urandom3 (coder_state_t state, polyvec_t v, const int_t m,
                    unsigned int mbits)
{
  poly_ptr poly;
  unsigned int i;

  _VEC_FOREACH_ELEM (v, i)
  {
    poly = polyvec_get_elem (v, i);
    coder_enc_urandom2 (state, poly, m, mbits);
  }
}

void
coder_enc_urandom4 (coder_state_t state, polymat_t v, const int_t m,
                    unsigned int mbits)
{
  poly_ptr poly;
  unsigned int i, j;

  _MAT_FOREACH_ELEM (v, i, j)
  {
    poly = polymat_get_elem (v, i, j);
    coder_enc_urandom2 (state, poly, m, mbits);
  }
}

void
coder_enc_urandom4diag (coder_state_t state, polymat_t v, const int_t m,
                        unsigned int mbits)
{
  poly_ptr poly;
  unsigned int i, j;

  ASSERT_ERR (polymat_is_upperdiag (v));

  _MAT_FOREACH_ELEM_UPPER (v, i, j)
  {
    poly = polymat_get_elem (v, i, j);
    coder_enc_urandom2 (state, poly, m, mbits);
  }
}

/*
 * encoding of (sorted) sparse matrix:
 * 16 bit number of elements
 * || (per element: 16 bit row || 16 bit col)
 * || (per element: encoding of poly)
 * 16 bit integers are little-endian.
 */
void
coder_enc_urandom5 (coder_state_t state, spolymat_t v, const int_t m,
                   unsigned int mbits)
{
  /* Sparse formats are not used by lin proofs; never fall back to raw writes. */
  if (state->bounded) { state->failed = 1; return; }
  const unsigned int len = 1 + v->nelems * 2;
  uint16_t buf[len], row, col;
  uint8_t *ptr;
  poly_ptr poly;
  unsigned int i, _bit;
  unsigned int nbytes = 0;
  uint8_t *_byte;

  ASSERT_ERR (state->out != NULL);
  ASSERT_ERR (state->in == NULL);
  ASSERT_ERR (v->nelems > 0);
  ASSERT_ERR (v->sorted);
  ASSERT_ERR (v->nelems <= UINT16_MAX);

  _byte = state->out;
  _bit = state->bit_off;

  buf[0] = htole16 (v->nelems);

  _SMAT_FOREACH_ELEM (v, i)
  {
    row = spolymat_get_row (v, i);
    col = spolymat_get_col (v, i);

    buf[1 + 2 * i] = htole16 (row);
    buf[1 + 2 * i + 1] = htole16 (col);
  }

  ptr = (uint8_t *)buf;
  for (i = 0; i < len * 2 * 8; i++)
    {
      if (ptr[i / 8] & (1 << (i % 8)))
        _byte[nbytes] |= (1 << _bit);

      _inc_idx_zero (_byte, &nbytes, &_bit);
    }

  state->byte_off += nbytes;
  state->bit_off = _bit;
  state->out += nbytes;

  _SMAT_FOREACH_ELEM (v, i)
  {
    poly = spolymat_get_elem (v, i);

    coder_enc_urandom2 (state, poly, m, mbits);
  }
}

/*
 * encoding of (sorted) sparse vector:
 * 16 bit number of elements
 * || (per element: 16 bit idx)
 * || (per element: encoding of poly)
 * 16 bit integers are little-endian.
 */
void
coder_enc_urandom6 (coder_state_t state, spolyvec_t v, const int_t m,
                   unsigned int mbits)
{
  if (state->bounded) { state->failed = 1; return; }
  const unsigned int len = 1 + v->nelems;
  uint16_t buf[len], idx;
  uint8_t *ptr;
  poly_ptr poly;
  unsigned int i, _bit;
  unsigned int nbytes = 0;
  uint8_t *_byte;

  ASSERT_ERR (state->out != NULL);
  ASSERT_ERR (state->in == NULL);
  ASSERT_ERR (v->nelems > 0);
  ASSERT_ERR (v->sorted);
  ASSERT_ERR (v->nelems <= UINT16_MAX);

  _byte = state->out;
  _bit = state->bit_off;

  buf[0] = htole16 (v->nelems);

  _SMAT_FOREACH_ELEM (v, i)
  {
    idx = spolyvec_get_elem_ (v, i);

    buf[1 + i] = htole16 (idx);
  }

  ptr = (uint8_t *)buf;
  for (i = 0; i < len * 2 * 8; i++)
    {
      if (ptr[i / 8] & (1 << (i % 8)))
        _byte[nbytes] |= (1 << _bit);

      _inc_idx_zero (_byte, &nbytes, &_bit);
    }

  state->byte_off += nbytes;
  state->bit_off = _bit;
  state->out += nbytes;

  _SMAT_FOREACH_ELEM (v, i)
  {
    poly = spolyvec_get_elem (v, i);

    coder_enc_urandom2 (state, poly, m, mbits);
  }
}

void
coder_dec_urandom5 (coder_state_t state, spolymat_t v, const int_t m,
                    unsigned int mbits)
{
  /* These sparse formats are not used by lin proofs. */
  if (state->bounded || state->failed) { state->failed = 1; return; }

  uint16_t header, row, col;
  uint8_t *ptr;
  unsigned int nelems, len;
  poly_ptr poly;
  unsigned int i, _bit;
  unsigned int nbytes = 0;
  const uint8_t *_byte;

  ASSERT_ERR (state->out == NULL);
  ASSERT_ERR (state->in != NULL);

  spolymat_set_empty (v);

  _byte = state->in;
  _bit = state->bit_off;

  header = 0;
  ptr = (uint8_t *)&header;
  for (i = 0; i < 16; i++)
    {
      if (_byte[nbytes] & (1 << _bit))
        ptr[i / 8] |= (1 << (i % 8));

      _inc_idx (&nbytes, &_bit);
    }
  nelems = le16toh (header);

  ASSERT_ERR (nelems <= v->nelems_max);

  len = nelems * 2;
  uint16_t buf[len];

  ptr = (uint8_t *)buf;
  for (i = 0; i < len * 2 * 8; i++)
    {
      if (_byte[nbytes] & (1 << _bit))
        ptr[i / 8] |= (1 << (i % 8));

      _inc_idx (&nbytes, &_bit);
    }

  state->byte_off += nbytes;
  state->bit_off = _bit;
  state->in += nbytes;

  _SMAT_FOREACH_ELEM (v, i)
  {
    row = le16toh (buf[2 * i]);
    col = le16toh (buf[2 * i + 1]);
    poly = spolymat_insert_elem (v, row, col);

    coder_dec_urandom2 (state, poly, m, mbits);
  }
}

void
coder_dec_urandom6 (coder_state_t state, spolyvec_t v, const int_t m,
                    unsigned int mbits)
{
  /* These sparse formats are not used by lin proofs. */
  if (state->bounded || state->failed) { state->failed = 1; return; }

  uint16_t header, idx;
  uint8_t *ptr;
  unsigned int nelems, len;
  poly_ptr poly;
  unsigned int i, _bit;
  unsigned int nbytes = 0;
  const uint8_t *_byte;

  ASSERT_ERR (state->out == NULL);
  ASSERT_ERR (state->in != NULL);

  spolyvec_set_empty (v);

  _byte = state->in;
  _bit = state->bit_off;

  header = 0;
  ptr = (uint8_t *)&header;
  for (i = 0; i < 16; i++)
    {
      if (_byte[nbytes] & (1 << _bit))
        ptr[i / 8] |= (1 << (i % 8));

      _inc_idx (&nbytes, &_bit);
    }
  nelems = le16toh (header);

  ASSERT_ERR (nelems <= v->nelems_max);

  len = nelems;
  uint16_t buf[len];

  ptr = (uint8_t *)buf;
  for (i = 0; i < len * 2 * 8; i++)
    {
      if (_byte[nbytes] & (1 << _bit))
        ptr[i / 8] |= (1 << (i % 8));

      _inc_idx (&nbytes, &_bit);
    }

  state->byte_off += nbytes;
  state->bit_off = _bit;
  state->in += nbytes;

  _SMAT_FOREACH_ELEM (v, i)
  {
    idx = le16toh (buf[2 * i]);
    poly = spolyvec_insert_elem (v, idx);

    coder_dec_urandom2 (state, poly, m, mbits);
  }
}

int
coder_dec_urandom3 (coder_state_t state, polyvec_t v, const int_t m,
                    unsigned int mbits)
{
  poly_ptr poly;
  unsigned int i;
  int rc;

  _VEC_FOREACH_ELEM (v, i)
  {
    poly = polyvec_get_elem (v, i);
    rc = coder_dec_urandom2 (state, poly, m, mbits);
    if (rc != 0)
      return 1;
  }
  return 0;
}

int
coder_dec_urandom4 (coder_state_t state, polymat_t v, const int_t m,
                    unsigned int mbits)
{
  poly_ptr poly;
  unsigned int i, j;
  int rc;

  _MAT_FOREACH_ELEM_UPPER (v, i, j)
  {
    poly = polymat_get_elem (v, i, j);
    rc = coder_dec_urandom2 (state, poly, m, mbits);
    if (rc != 0)
      return 1;
  }
  return 0;
}

int
coder_dec_urandom4diag (coder_state_t state, polymat_t v, const int_t m,
                        unsigned int mbits)
{
  poly_ptr poly;
  unsigned int i, j;
  int rc;

  ASSERT_ERR (polymat_is_upperdiag (v));

  _MAT_FOREACH_ELEM_UPPER (v, i, j)
  {
    poly = polymat_get_elem (v, i, j);
    rc = coder_dec_urandom2 (state, poly, m, mbits);
    if (rc != 0)
      return 1;
  }
  return 0;
}

void
coder_enc_grandom3 (coder_state_t state, polyvec_t v, unsigned int log2o)
{
  poly_ptr poly;
  unsigned int i;

  _VEC_FOREACH_ELEM (v, i)
  {
    poly = polyvec_get_elem (v, i);
    coder_enc_grandom2 (state, poly, log2o);
  }
}

void
coder_enc_ghint3 (coder_state_t state, polyvec_t ghint)
{
  poly_ptr poly;
  unsigned int i;

  _VEC_FOREACH_ELEM (ghint, i)
  {
    poly = polyvec_get_elem (ghint, i);
    coder_enc_ghint2 (state, poly);
  }
}

void
coder_dec_grandom3 (coder_state_t state, polyvec_t v, unsigned int log2o)
{
  poly_ptr poly;
  unsigned int i;

  _VEC_FOREACH_ELEM (v, i)
  {
    poly = polyvec_get_elem (v, i);
    coder_dec_grandom2 (state, poly, log2o);
  }
}

void
coder_dec_ghint3 (coder_state_t state, polyvec_t ghint)
{
  poly_ptr poly;
  unsigned int i;

  _VEC_FOREACH_ELEM (ghint, i)
  {
    poly = polyvec_get_elem (ghint, i);
    coder_dec_ghint2 (state, poly);
  }
}

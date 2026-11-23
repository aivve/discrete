#include "lazer.h"
#include "commitment_matrix.h"
static void xds_set_matrix(polymat_t a) {
  for(unsigned r=0;r<3;r++) for(unsigned j=0;j<13;j++) for(unsigned k=0;k<64;k++)
    int_set_i64(poly_get_coeff(polymat_get_elem(a,r,j),k),xds_matrix[r][j*64+k]);
}

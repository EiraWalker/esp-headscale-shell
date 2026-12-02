/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BOARD_HTTP_H_
#define BOARD_HTTP_H_

/* Transfer an already-bound TLS-PSK listener to the single HTTP worker. */
void board_http_start(int listener);

#endif /* BOARD_HTTP_H_ */

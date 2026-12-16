#ifndef MOPHER_WATCHDOG_H
#define MOPHER_WATCHDOG_H

void watchdog(var_t *table, char *stage);
void watchdog_check(void);
void watchdog_close(var_t *table);
void watchdog_clear(void);

#ifdef DEBUG
void watchdog_test(int n);
#endif

#endif /* MOPHER_WATCHDOG_H */

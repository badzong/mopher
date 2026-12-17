#ifndef _MODULES_H_
#define _MODULES_H_

#define MODULE_PREFIX     "mopher_"
#define MODULE_PREFIX_LEN 7

#if defined(__GNUC__) || defined(__clang__)
#define MOPHER_MODULE_EXPORT __attribute__((visibility("default")))
#else
#define MOPHER_MODULE_EXPORT
#endif

typedef int (*module_init_t)(void);
typedef void (*module_fini_t)(void);

typedef struct module
{
	char		*mod_name;
	char		*mod_path;
	module_init_t	 mod_init;
	module_fini_t	 mod_fini;
	void		*mod_handle;
} module_t;

/*
 * Prototypes
 */

void module_glob(const char *path);
void module_load(char *file);
void module_init(int glob, ...);
int module_exists(char *mod);
void module_clear(void);

#endif /* _MODULES_H_ */

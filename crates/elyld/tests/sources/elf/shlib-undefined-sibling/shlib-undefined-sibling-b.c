//#Shared:shlib-undefined-sibling-dep.c

int dep_fn(void);

int b_fn(void) { return dep_fn(); }

//#AbstractConfig:default
//#Mode:dynamic
//#RunEnabled:false

//#Config:shared-single:default
//#ReferenceLinkers:bfd
//#CompArgs:-fPIC
//#LinkArgs:-shared -F foo.so
//#ExpectDynamic:DT_FILTER count=1
//#Contains:foo.so
//#DiffIgnore:.dynamic.DT_RELA*

// Multiple -F / --filter flags emit multiple DT_FILTER entries (matching lld/mold).
//#Config:shared-multi:default
//#ReferenceLinkers:lld
//#CompArgs:-fPIC
//#LinkArgs:-shared -F foo.so --filter bar.so --filter=baz.so
//#ExpectDynamic:DT_FILTER count=3
//#Contains:foo.so
//#Contains:bar.so
//#Contains:baz.so
//#DiffIgnore:.dynamic.DT_RELA*

//#Config:exec-error:default
//#ReferenceLinkers:bfd
//#CompArgs:-fPIE
//#LinkArgs:-pie -F foo.so
//#ExpectError:may not be used without -shared

int filter_export(void) { return 42; }

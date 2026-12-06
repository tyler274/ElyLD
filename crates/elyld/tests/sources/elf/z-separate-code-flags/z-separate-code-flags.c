//#AbstractConfig:default
//#Arch:x86_64
//#Mode:dynamic
//#RunEnabled:false
//#ReferenceLinkers:bfd
//#CompArgs:-fPIC
//#DiffIgnore:.dynamic.DT_RELA*

//#Config:nodlopen-initfirst:default
//#LinkArgs:-shared -z nodlopen -z initfirst
//#ExpectDynamic:DT_FLAGS_1

//#Config:separate-code-2m:default
//#LinkArgs:-pie -z separate-code -z max-page-size=0x200000
//#ExpectLoadAlignment:0x200000 0x200000
//#ExpectProgramHeader:LOAD flags=RX,offset=0x200000,sections=[.text,*]
//#DiffIgnore:section.got

void _start(void) {}

/* Inert, non-secret fixture. The tests never load or invoke this shared object. */
const char fxapk_public_fixture[] = "\0FXAPK_FIXTURE_SLOT=PUBLIC_PLACEHOLDER_V1";
int JNI_OnLoad(void *unused_vm, void *unused_arg) { return 0; }
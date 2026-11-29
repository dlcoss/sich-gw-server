/*
 * Native MSVC C++ decorated ABI export trampolines for GW_Server.DLL (Win32 x86).
 * Exports the exact 6 retail __cdecl C++ symbols without .def '@' ordinal splitting.
 * License: MIT
 */
extern "C" {
int           __cdecl sich_c_GW_InitAll(void);
unsigned long __cdecl sich_c_GW_SendRequest(char* data, int size);
unsigned long __cdecl sich_c_GW_GetRequestResult(unsigned long handle, char** out_data, int* out_size);
void          __cdecl sich_c_GW_Process(void);
void          __cdecl sich_c_GW_CloseRequest(unsigned long handle);
void          __cdecl sich_c_GW_CloseAll(void);
}

__declspec(dllexport) int __cdecl GW_InitAll(void) {
    return sich_c_GW_InitAll();
}

__declspec(dllexport) unsigned long __cdecl GW_SendRequest(char* data, int size) {
    return sich_c_GW_SendRequest(data, size);
}

__declspec(dllexport) unsigned long __cdecl GW_GetRequestResult(unsigned long handle, char** out_data, int* out_size) {
    return sich_c_GW_GetRequestResult(handle, out_data, out_size);
}

__declspec(dllexport) void __cdecl GW_Process(void) {
    sich_c_GW_Process();
}

__declspec(dllexport) void __cdecl GW_CloseRequest(unsigned long handle) {
    sich_c_GW_CloseRequest(handle);
}

__declspec(dllexport) void __cdecl GW_CloseAll(void) {
    sich_c_GW_CloseAll();
}

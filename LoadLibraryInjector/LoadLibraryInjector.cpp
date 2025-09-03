#include <iostream>
#include <windows.h>
#include <winternl.h>
#pragma comment(lib,"ntdll.lib")

EXTERN_C NTSTATUS NTAPI NtQuerySystemInformation(
	SYSTEM_INFORMATION_CLASS SystemInformationClass,
	PVOID                    SystemInformation,
	ULONG                    SystemInformationLength,
	PULONG                   ReturnLength
);

DWORD Return_PID(const wchar_t* Proc_Name) {
	ULONG Buffer_Size = 1024 * 1024;
	PVOID Buffer = malloc(Buffer_Size);
	NtQuerySystemInformation(SystemProcessInformation, Buffer, Buffer_Size, NULL);
	SYSTEM_PROCESS_INFORMATION* spi = (SYSTEM_PROCESS_INFORMATION*)Buffer;
	while (true) {
		if (spi->ImageName.Buffer && _wcsicmp(Proc_Name, spi->ImageName.Buffer) == 0) {
			return (DWORD)spi->UniqueProcessId;
			free(Buffer);
			break;
		}
		if (spi->NextEntryOffset == 0) break;
		spi = (SYSTEM_PROCESS_INFORMATION*)((BYTE*)spi + spi->NextEntryOffset);
	}
	free(Buffer);
	return 0;
}

BOOL Inject(DWORD PID,const wchar_t* Dll_Path) {
	HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, PID);
	SIZE_T size = 1024 * 1024;
	LPVOID Alloc = VirtualAllocEx(hProc, NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (Alloc == NULL) {
		std::wcout << L"[!] Could Not Allocate Memory Into Target Process\n";
		return FALSE;
	}
	else {
		std::wcout << L"[+] Allocated Memory Into Target Process\n";
	}
	BOOL Write_MEM = WriteProcessMemory(hProc, Alloc, Dll_Path, (wcslen(Dll_Path) + 1) * sizeof(wchar_t), NULL);
	if (!Write_MEM) {
		std::wcout << L"[!] Could Not Write Dll Path Into Memory\n";
		return FALSE;
	}
	else {
		std::wcout << L"[+] Wrote Dll Path Into Memory\n";
	}
	HANDLE hThread = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW")), Alloc, 0, NULL);
	if (hThread == NULL) {
		std::wcout << L"[!] Could Not Create Remote Thread\n";
		return FALSE;
	}
	else {
		std::wcout << L"[+] Created Remote Thread\n";
		WaitForSingleObject(hThread, INFINITE);
		CloseHandle(hThread);
	}

	return TRUE;

}

int wmain(int argc, const wchar_t* argv[]) {
	if (argc < 3) {
		std::wcout << L"Not enough arguements,\nExample: LoadLibraryInjector.exe <processname.exe> \"C:\\Path\\To\\Dll.dll\"" << std::endl;
		return 0;
	}
	else {
		DWORD PID = Return_PID(argv[1]);
		if (PID == 0) {
			std::wcout << L"[!] Process not found" << std::endl;
			return 0;
		}
		else {
			std::wcout << L"[+] Process Found, Preparing Injection\n";
			BOOL Injected = Inject(PID,argv[2]);
			if (Injected) {
				std::wcout << L"Successfully Injected DLL\n";
				return 0;
			}
			else {
				std::wcout << L"[!] ERRORED!\n";
				return 0;
			}
		}
	}
	return 0;
}
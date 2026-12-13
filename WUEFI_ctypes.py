#!/usr/bin/python3

import ctypes

from ctypes import (
	Array,
	WinDLL,
	WinError,
	get_last_error,
	wintypes
)

from typing import Callable,Optional,Union

from WUEFI_symbols import (
	_KERNEL32,
	# _Win32_GetFwEnVarW,
	# _Win32_GetFwType,
	# _Win32_SetFwEnvVarExW,

	_EFI_GLOBALVAR,
	_EFI_VAR_NON_VOLATILE,
	_EFI_VAR_BOOTSERVICE_ACCESS,
	_EFI_VAR_RUNTIME_ACCESS
)

###############################################################################

# Win32 API client

def init_kernel32()->WinDLL:

	# Returns the Windows API client for WUEFI with the necessary methods

	k32:WinDLL=WinDLL(
		_KERNEL32,
		use_last_error=True
	)

	# METHOD: GetFirmwareType()

	k32.GetFirmwareType.argtypes=[
		ctypes.POINTER(wintypes.DWORD)
	]
	k32.GetFirmwareType.restype=wintypes.BOOL

	# METHOD: GetFirmwareEnvironmentVariableW()

	k32.GetFirmwareEnvironmentVariableW.argtypes=[
		# lpName
			wintypes.LPCWSTR,
		# lpGuid
			wintypes.LPCWSTR,
		# pBuffer
			ctypes.c_void_p,
		# nSize
			wintypes.DWORD
	]
	k32.GetFirmwareEnvironmentVariableW.restype=wintypes.DWORD

	# METHOD: SetFirmwareEnvironmentVariableExW()

	k32.SetFirmwareEnvironmentVariableExW.argtypes=[
		# lpName
			wintypes.LPCWSTR,
		# lpGuid
			wintypes.LPCWSTR,
		# pValue
			ctypes.c_void_p,
		# nSize
			wintypes.DWORD,
		# dwAttributes
			wintypes.DWORD
	]
	k32.SetFirmwareEnvironmentVariableExW.restype=wintypes.BOOL

	return k32

###############################################################################

# Basic functions

def get_fwtype(
		kernel32:Optional[WinDLL],
		debug:bool=False
	)->Optional[int]:

	# Returns the firmware type as an int

	# 1 => Legacy Boot
	# 2 => UEFI Boot

	k32:Optional[WinDLL]=kernel32

	if k32 is None:

		k32=ctypes.WinDLL(
			"kernel32",
			use_last_error=True
		)

		k32.GetFirmwareType.argtypes=[
			ctypes.POINTER(wintypes.DWORD)
		]
		k32.GetFirmwareType.restype=wintypes.BOOL

	method:Callable=k32.GetFirmwareType

	res_dword=wintypes.DWORD()
	if not method(
			ctypes.byref(res_dword)
		):

		err=get_last_error()
		err_msg="Failed to determine the type of firmware"
		if debug:
			raise WinError(err,err_msg)
		print(err,err_msg)

		return None

	return res_dword.value

def read_efi_variable(
		kernel32:Optional[WinDLL],
		varname:str,
		efiguid:str=_EFI_GLOBALVAR,
		debug:bool=True
	)->Optional[bytes]:

	# Reads an EFI variable

	k32:Optional[WinDLL]=kernel32

	if k32 is None:

		k32=ctypes.WinDLL(
			"kernel32",
			use_last_error=True
		)

		k32.GetFirmwareEnvironmentVariableW.argtypes=[
			# lpName
				wintypes.LPCWSTR,
			# lpGuid
				wintypes.LPCWSTR,
			# pBuffer
				ctypes.c_void_p,
			# nSize
				wintypes.DWORD
		]
		k32.GetFirmwareEnvironmentVariableW.restype=wintypes.DWORD

	method:Callable=k32.GetFirmwareEnvironmentVariableW

	size_base=256
	size=size_base

	data:Optional[bytes]=None

	err_msg:Optional[str]=None
	err=-1

	while True:

		buff=ctypes.create_string_buffer(size)
		howmuch=method(
			varname,
			efiguid,
			buff,
			size
		)
		if howmuch>0:
			data=buff.raw[:howmuch]
			break

		err=get_last_error()

		if err==122:
			size=size+size_base
			continue

		if err==203:
			err_msg=f"EFI var not found: {varname}"
			break

		err_msg=f"Failed to find EFI var: {varname}"
		break

	if err_msg is not None:

		if debug:
			raise WinError(err,err_msg)

		print(err,err_msg)
		return None

	return data

def write_efi_variable(
		kernel32:Optional[WinDLL],
		varname:str,
		varvalue:Optional[bytes],
		efiguid:str=_EFI_GLOBALVAR,
		efiattrs:int=(
			_EFI_VAR_NON_VOLATILE
				| _EFI_VAR_BOOTSERVICE_ACCESS
				| _EFI_VAR_RUNTIME_ACCESS
		),
		debug:bool=False,
	)->bool:

	# Sets a new value for an EFI variable
	# If the value is None, the variable gets erased

	k32:Optional[WinDLL]=kernel32

	if k32 is None:

		k32=ctypes.WinDLL(
			"kernel32",
			use_last_error=True
		)

		k32.SetFirmwareEnvironmentVariableExW.argtypes=[
			# lpName
				wintypes.LPCWSTR,
			# lpGuid
				wintypes.LPCWSTR,
			# pValue
				ctypes.c_void_p,
			# nSize
				wintypes.DWORD,
			# dwAttributes
				wintypes.DWORD
		]
		k32.SetFirmwareEnvironmentVariableExW.restype=wintypes.BOOL

	method=k32.SetFirmwareEnvironmentVariableExW

	valbuff:Optional[Array]=None
	valpoint:Optional[Array]=None
	valsize=0

	if varvalue is not None:
		valbuff=ctypes.create_string_buffer(varvalue)
		valpoint=valbuff
		valsize=len(varvalue)

	done=method(
		varname,efiguid,
		valpoint,valsize,
		efiattrs
	)

	if not done==1:

		err=get_last_error()
		err_msg=(
			"Failed to set new value"
			" for the selected EFI var"
		)

		if debug:
			raise WinError(err,err_msg)
		print(err,err_msg)

	return done==1


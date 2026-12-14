#!/usr/bin/python3

# OK

# import ctypes
from ctypes import (
	WinDLL,
	# Array,WinError,
	# get_last_error,wintypes,
)

import struct

from typing import Mapping,Optional,Union

from WUEFI_ctypes import (
	read_efi_variable,
	write_efi_variable
)

from WUEFI_serde import (

	parse_efi_BootOrder,
	parse_efi_EFI_LOAD_OPTION,
		# parse_efi_elo_filepathlist,

	build_efi_BootOrder,
	build_efi_elo_Description
)

from WUEFI_symbols import (

	_ELO_ATTR_ACTIVE,
	_ELO_ATTR_CATEGORY_BOOT,
	_ELO_NODE_END,

	_EFI_IMG_SEC_DB_GUID,

	# _EFI_GLOBALVAR,
	# _EFI_VAR_NON_VOLATILE,
	# _EFI_VAR_BOOTSERVICE_ACCESS,
	# _EFI_VAR_RUNTIME_ACCESS
)

from WUtils import is_hex as util_is_hex

###############################################################################

# Lower level functions

# def get_fwtype(
# 		fun_GetFirmwareType:Callable,
# 		debug:bool=False
# 	)->Optional[int]:

# 	# Returns the firmware type as an int

# 	res_dword=wintypes.DWORD()
# 	if not fun_GetFirmwareType(
# 			ctypes.byref(res_dword)
# 		):

# 		err=get_last_error()
# 		err_msg="Failed to determine the type of firmware"
# 		if debug:
# 			raise WinError(err,err_msg)
# 		print(err,err_msg)

# 		return None

# 	return res_dword.value

# def read_efi_variable(
# 		fun_GetFirmwareEnvironmentVariableW:Callable,
# 		varname:str,
# 		efiguid:str=_EFI_GLOBALVAR,
# 		debug:bool=True
# 	)->Optional[bytes]:

# 	# Reads an EFI variable

# 	size_base=256
# 	size=size_base

# 	data:Optional[bytes]=None

# 	err_msg:Optional[str]=None
# 	err=-1

# 	while True:

# 		buff=ctypes.create_string_buffer(size)
# 		howmuch=fun_GetFirmwareEnvironmentVariableW(
# 			varname,
# 			efiguid,
# 			buff,
# 			size
# 		)
# 		if howmuch>0:
# 			data=buff.raw[:howmuch]
# 			break

# 		err=get_last_error()

# 		if err==122:
# 			size=size+size_base
# 			continue

# 		if err==203:
# 			err_msg=f"EFI var not found: {varname}"
# 			break

# 		err_msg=f"Failed to find EFI var: {varname}"
# 		break

# 	if err_msg is not None:

# 		if debug:
# 			raise WinError(err,err_msg)
# 		print(err,err_msg)

# 		return None

# 	return data

# def write_efi_variable(
# 		fun_SetFirmwareEnvironmentVariableExW:Callable,
# 		varname:str,
# 		varvalue:Optional[bytes],
# 		efiguid:str=_EFI_GLOBALVAR,
# 		efiattrs:int=(
# 			_EFI_VAR_NON_VOLATILE
# 				| _EFI_VAR_BOOTSERVICE_ACCESS
# 				| _EFI_VAR_RUNTIME_ACCESS
# 		),
# 		debug:bool=False,
# 	)->bool:

# 	# Sets a new value for an EFI variable
# 	# If the value is None, the variable gets erased

# 	valbuff:Optional[Array]=None
# 	valpoint:Optional[Array]=None
# 	valsize=0

# 	if varvalue is not None:
# 		valbuff=ctypes.create_string_buffer(varvalue)
# 		valpoint=valbuff
# 		valsize=len(varvalue)

# 	done=fun_SetFirmwareEnvironmentVariableExW(
# 		varname,efiguid,
# 		valpoint,valsize,
# 		efiattrs
# 	)

# 	if not done==1:

# 		err=get_last_error()
# 		err_msg=(
# 			"Failed to set new value"
# 			" for the selected EFI var"
# 		)

# 		if debug:
# 			raise WinError(err,err_msg)
# 		print(err,err_msg)

# 	return done==1

###############################################################################

def get_evar_BootCurrent(
		kernel32:Optional[WinDLL],
		return_content:bool=False,
		raw_only:bool=False,
		debug:bool=False
	)->Union[bytes,Mapping,Optional[str]]:

	# Get the value inside the "BootCurrent" EFI variable

	data:Optional[bytes]=read_efi_variable(
		kernel32,
		"BootCurrent",
		debug=debug
	)

	if not isinstance(data,(bytes,bytearray)):
		if return_content:
			return {}
		return None

	if return_content:

		data_unpkg=struct.unpack("<H",data)
		boot_entry=f"Boot{data_unpkg[0]:04X}"

		evar_raw=read_efi_variable(
			kernel32,
			boot_entry,
			debug=debug
		)

		if raw_only:
			return evar_raw

		return parse_efi_EFI_LOAD_OPTION(
			evar_raw,
			name=boot_entry
		)

	# BY DEFAULT WE DO NOT REUTRN THE CONTENT, ONLY THE NAME

	if raw_only:
		return data

	data_unpkg=struct.unpack("<H",data)
	boot_entry=f"Boot{data_unpkg[0]:04X}"

	return boot_entry

def get_evar_BootNext(
		kernel32:Optional[WinDLL],
		return_content:bool=False,
		raw_only:bool=False,
		debug:bool=False
	)->Optional[str]:

	# Get the value inside the "BootNext" EFI variable

	data:Optional[bytes]=read_efi_variable(
		kernel32,
		"BootNext",
		debug=debug
	)
	if not isinstance(data,(bytes,bytearray)):
		if return_content:
			return {}
		return None

	if return_content:

		data_unpkg=struct.unpack("<H",data)
		boot_entry=f"Boot{data_unpkg[0]:04X}"

		evar_raw=read_efi_variable(
			# fun_GetFirmwareEnvironmentVariableW,
			kernel32,
			boot_entry
		)

		if raw_only:
			return evar_raw

		return parse_efi_EFI_LOAD_OPTION(
			evar_raw,
			name=boot_entry
		)

	# BY DEFAULT WE DO NOT REUTRN THE CONTENT, ONLY THE NAME

	if raw_only:
		return data

	data_unpkg=struct.unpack("<H",data)
	boot_entry=f"Boot{data_unpkg[0]:04X}"

	return boot_entry

def set_evar_BootNext(
		# fun_SetFirmwareEnvironmentVariableExW:Callable,
		kernel32:Optional[WinDLL],
		boot_entry:str,
		debug:bool=False,
	)->bool:

	# Set the new value for the "BootNext" EFI variable

	if not len(boot_entry)==8:
		return False

	if not boot_entry.startswith("Boot"):
		return False

	boot_num=int(boot_entry[4:],16)

	boot_next_val=struct.pack(
		"<H",boot_num
	)

	done=write_efi_variable(
		# fun_SetFirmwareEnvironmentVariableExW,
		kernel32,
		"BootNext",boot_next_val,
		debug=debug
	)

	return done

def get_evar_BootOrder(
		# fun_GetFirmwareEnvironmentVariableW:Callable,
		kernel32:Optional[WinDLL],
		as_tuple:bool=False,
		raw_only:bool=False,
		debug:bool=False
	)->Optional[Union[tuple,list],bytes]:

	# Get the value inside the "BootOrder" EFI Variable

	data:Optional[bytes]=read_efi_variable(
		# fun_GetFirmwareEnvironmentVariableW,
		kernel32,
		"BootOrder",
		debug=debug
	)
	if data is None:
		if as_tuple:
			return []
		return None

	if raw_only:
		return data

	boot_order=parse_efi_BootOrder(data,as_list=as_tuple)

	if debug:
		print(
			"get_evar_BootOrder():",
			boot_order
		)

	return boot_order

def set_evar_BootOrder(
		# fun_SetFirmwareEnvironmentVariableExW:Callable,
		kernel32:Optional[WinDLL],
		boot_order:Union[tuple,list],
		debug:bool=False
	)->Union[bytes,bool]:

	data_bytes=build_efi_BootOrder(boot_order)

	if debug:
		return data_bytes

	ok=write_efi_variable(
		# fun_SetFirmwareEnvironmentVariableExW,
		kernel32,
		"BootOrder",
		data_bytes,
		debug=debug
	)

	return ok

def get_evar_BootNNNN(
		# fun_GetFirmwareEnvironmentVariableW,
		kernel32:Optional[WinDLL],
		boot_entry:str,
		raw_only:bool=False,
		debug:bool=False,
	)->dict:

	# Gets the contents of a specific boot entry (EFI LOAD OPTION)

	if not len(boot_entry)==8:
		return {}

	if not boot_entry[0:4]=="Boot":
		return {}

	if not util_is_hex(boot_entry[4:]):
		return {}

	data_bytes=read_efi_variable(
		# fun_GetFirmwareEnvironmentVariableW,
		kernel32,
		boot_entry,
		debug=debug
	)

	if raw_only:
		return data_bytes

	if data_bytes is None:
		return {}

	data_bytes_size=len(data_bytes)

	if debug:
		print(
			"LEN; RAW DATA:",
			data_bytes_size,
			data_bytes
		)

	data_ok=parse_efi_EFI_LOAD_OPTION(
		data_bytes,
		name=boot_entry,
		debug=debug
	)

	return data_ok

def set_evar_BootNNNN(

		# If None instead of Callback, it will return the payload and not write it
		# fun_SetFirmwareEnvironmentVariableExW:Optional[Callable],

		# If None, it will return the payload and not write it
		# fun_SetFirmwareEnvironmentVariableExW:Optional[Callable],

		kernel32:Optional[WinDLL],

		# Boot####
			boot_entry:str,
		# The name of a Bootloader or an OS for example
			description:str,
		# List of nodes WITHOUT including the end of filepath node
			nodes:list,
		# Attributes (don't touch this unless you know what you're doing)
			attributes:int=(
				_ELO_ATTR_ACTIVE | _ELO_ATTR_CATEGORY_BOOT
			),
		# the OptionalData field
			opdata:Optional[bytes]=None,

		debug:bool=False
	)->Union[bool,Optional[bytes]]:

	bytes_fpathlst=b""
	for nnn in nodes:
		bytes_fpathlst=bytes_fpathlst+nnn
	bytes_fpathlst=bytes_fpathlst+_ELO_NODE_END

	fpathlst_len=len(bytes_fpathlst)

	# PAYLOAD CONSTRUCTION

	payload=b""

	# Field 1
	# Attributes
	# UINT32
	# Size 4

	bytes_attributes=struct.pack("<I",attributes)

	if debug:
		assert len(bytes_attributes)==4

	payload=payload+bytes_attributes

	# Field 2
	# FilePathListLength
	# UINT16
	# Offset 0x04
	# Size 2

	bytes_fpathlst_len=fpathlst_len.to_bytes(
		length=2,
		byteorder="little"
	)

	if debug:
		assert len(bytes_fpathlst_len)==2

	payload=payload+bytes_fpathlst_len

	# Field 3
	# Description
	# UTF-16 string, Null term.
	# Offset 0x06
	# Size any

	payload=payload+build_efi_elo_Description(description)

	# Field 4
	# FilePathList
	# Complicated shit
	# Offset depends on where does Desccription ends
	# Size is given by FilePathListLength

	payload=payload+bytes_fpathlst

	# Field 5
	# OptionalData

	if isinstance(opdata,bytes):

		payload=payload+opdata

	if debug:

		# NOTE:
		# Since this function is highly dangerous, the debug argument will return
		# the constructed payload that has been formed and it will NOT perform a
		# write operation

		return payload

	if not isinstance(kernel32,WinDLL):

		return payload

	ok=write_efi_variable(
		kernel32,
		boot_entry,payload,
		debug=debug
	)

	return ok

###############################################################################

# Other EFI variales outside the BootNNNN scheme

def get_evar_SecureBoot(
		kernel32:WinDLL,
		raw_only:bool=False,
		bool_only:bool=False,
		debug:bool=False
	)->Union[bool,int,Optional[bytes],Optional[bytearray]]:

	# Get the SecureBoot EFI variable

	# By default you get it as an integer, with zero meaning secure boot is
	# inactive and 1 meaning that it is active

	data:Optional[bytes]=read_efi_variable(
		kernel32,"SecureBoot",
		debug=debug
	)
	if data is None:
		return None

	if raw_only:
		return data

	data_ok=int.from_bytes(data,byteorder="little")

	if bool_only:

		if data_ok==0:
			return False
		if data_ok==1:
			return True

		return None

	return data_ok

def get_evar_SetupMode(
		kernel32:WinDLL,
		raw_only:bool=False,
		bool_only:bool=False,
		debug:bool=False
	)->Union[bool,int,Optional[bytes],Optional[bytearray]]:

	# Get the SetupMode EFI variable

	# SetupMode indicates wether the firmware requires authentication for making
	# changes in other variables such as PK, KEK, db, and dbx

	data:Optional[bytes]=read_efi_variable(
		kernel32,"SetupMode",
		debug=debug
	)
	if data is None:
		return None

	if raw_only:
		return data

	data_ok=int.from_bytes(data,byteorder="little")

	if bool_only:

		if data_ok==0:
			return False
		if data_ok==1:
			return True

		return None

	return data_ok

def get_evar_DB(
		kernel32:Optional[WinDLL],
		debug:bool=False,
	)->Union[Optional[bytes],Optional[bytearray]]:

	data:Optional[bytes]=read_efi_variable(
		kernel32,"db",
		efiguid=_EFI_IMG_SEC_DB_GUID,
		# efiguid="{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}",
		debug=debug
	)
	if data is None:
		return None

	return data


if __name__=="__main__":

	# Some tests

	from sys import exit as sys_exit
	from sys import argv as sys_argv

	from WPrivilege import (
		query_proc_priv_info,
		env_gain_extra_priv
	)
	from WUEFI_ctypes import init_kernel32,get_fwtype

	from WUEFI_serde import parse_efi_EFI_SIGNATURE_LIST

	# from WUEFI_ctypes import (
	# 	init_kernel32,
	# 	import_GetFwType,
	# 	import_GetFwEnVarW,
	# 	import_SetFwEnvVarExW
	# )
	# from WUtils_windows import is_fwtype_uefi

	arg_main=sys_argv[1].strip().lower()

	_BOOT_ORDER_ADD_FIRST="BootOrder.add_first"
	_BOOT_ORDER_ADD_LAST="BootOrder.add_last"
	_BOOT_ORDER_REMOVE="BootOrder.remove"

	if arg_main=="help":

		epoint=sys_argv[0]
		is_exe=epoint.endswith(".exe")

		if is_exe:
			epoint=f"> {epoint}"
		if not is_exe:
			epoint=f"> python {epoint}"

		print(
			f"\nGet boot entries, BootOrder, BootNext, and BootOrder):\n{epoint}",
			"get|read","$EFI_VARIABLE"
		)

		print(
			f"\nSet BootNext variable:\n{epoint}",
			"set|write","BootNext","$BootNNNN"
		)

		print(
			f"\nAppend a boot entry at the end of the boot order:\n{epoint}",
			"set|write",_BOOT_ORDER_ADD_LAST,"$BootNNNN"
		)

		print(
			f"\nAdd the boot entry to the fist place of the boot order:\n{epoint}",
			"set|write",_BOOT_ORDER_ADD_FIRST,"$BootNNNN"
		)

		print(
			f"\nRemove a boot entry from the boot order:\n{epoint}",
			"set|write",_BOOT_ORDER_REMOVE,"$BootNNNN"
		)

		sys_exit(0)

	if not query_proc_priv_info(
			get_is_elevated=False,
			get_is_admin=True
		):
		print("You must run this program as administrator")
		sys_exit(0)

	env_gain_extra_priv()

	WUEFI_client:WinDLL=init_kernel32()

	if not get_fwtype(WUEFI_client)==2:

		print("CANNNOT UNDER A NON UEFI/EFI BOOTED SYSTEM")
		sys_exit(0)

	if arg_main in ("get","read"):

		evar=sys_argv[2].strip()

		if evar=="BootCurrent":
			print(
				f"{evar}:",
				get_evar_BootCurrent(
					WUEFI_client,
					return_content=True
				)
			)
			sys_exit(0)

		if evar=="BootNext":
			print(
				f"{evar}:",
				get_evar_BootNext(WUEFI_client)
			)
			sys_exit(0)

		if evar=="BootOrder":
			print(
				f"{evar}:",
				get_evar_BootOrder(WUEFI_client)
			)
			sys_exit(0)

		if evar.startswith("Boot"):
			print(
				f"{evar}:",
				get_evar_BootNNNN(WUEFI_client,evar)
			)
			sys_exit(0)

		if evar=="SetupMode":
			print(
				f"{evar}:",
				get_evar_SetupMode(WUEFI_client,bool_only=True)
			)
			sys_exit(0)

		if evar=="SecureBoot":
			print(
				f"{evar}:",
				get_evar_SecureBoot(WUEFI_client,bool_only=True)
			)
			sys_exit(0)

		if evar=="db":

			data=get_evar_DB(WUEFI_client)

			print(
				f"{evar}:",
				parse_efi_EFI_SIGNATURE_LIST(data)
			)
			sys_exit(0)

		data=read_efi_variable(WUEFI_client,evar)

		print(f"RAW VALUE:{evar}:",data)

		sys_exit(0)

	if arg_main in ("set","write"):

		arg_action=sys_argv[2].strip()

		if arg_action=="BootNext":

			evar=sys_argv[3].strip()

			if set_evar_BootNext(WUEFI_client,evar):
				print(f"new BootNext: {evar}")
				sys_exit(0)

			print("FAILED")
			sys_exit(1)

		if arg_action in (
				_BOOT_ORDER_ADD_FIRST,
				_BOOT_ORDER_ADD_LAST,
				_BOOT_ORDER_REMOVE
			):

			evar=sys_argv[3].strip()

			boot_order=get_evar_BootOrder(WUEFI_client)

			if arg_action==_BOOT_ORDER_REMOVE:

				if evar in boot_order:

					boot_order.remove(evar)

					if set_evar_BootOrder(WUEFI_client,boot_order):
						print("NEW BootOrder:",boot_order)
						sys_exit(0)

					print("FAILED")
					sys_exit(1)

			if arg_action==_BOOT_ORDER_ADD_LAST:

				if evar in boot_order:
					boot_order.remove(evar)

				boot_order.append(evar)

				if set_evar_BootOrder(
						WUEFI_client,
						boot_order,
						debut=True
					):
					print("NEW BootOrder:",boot_order)
					sys_exit(0)

				print("FAILED")
				sys_exit(1)

			if arg_action==_BOOT_ORDER_ADD_FIRST:
	
				if evar in boot_order:
					boot_order.remove(evar)
					print("AFTER REMOVAL",boot_order)

				boot_order_new=[evar]

				boot_order_new.extend(boot_order)
	
				if set_evar_BootOrder(
						WUEFI_client,
						boot_order_new
					):
					print("NEW BootOrder:",boot_order_new)
					sys_exit(0)

				print("FAILED")
				sys_exit(1)

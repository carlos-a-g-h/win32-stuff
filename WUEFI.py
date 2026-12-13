#!/usr/bin/python3

from ctypes import WinDLL

from secrets import token_hex
from typing import Mapping,Optional,Union

from WUEFI_bcdedit import (

	cmd_entry_copy as bcdedit_copy,
	cmd_entry_modify as bcdedit_set,

	cmd_fw_do_modify_addfirst_force as bcdedit_fwdo_add1st,
	cmd_fw_bs_modify as bcdedit_fwbs_new
)

from WUEFI_evars import (

	read_efi_variable,
	write_efi_variable,

	get_evar_BootOrder,
	# get_evar_BootNNNN,
	set_evar_BootNext,
	set_evar_BootOrder
)

from WUEFI_serde import (

	parse_efi_EFI_LOAD_OPTION,
	build_efi_elo_Description,
	build_efi_elo_fpl_node_Media_FilePath
)

from WUEFI_symbols import _ELO_NODE_MEDIA_FILEPATH,_ELO_NODE_END,_NULLTERM,_ENC_UTF16LE

from WUtils import is_uint32
# from WUtils import fix_str,is_uint32

# def func_query_firmware_entries(
# 		fun_GetFwEnVarW:Callable,
# 		match_description:Optional[str]=None,
# 		match_metadata:Optional[Union[bytes,bytearray]]=None,
# 		detail_level:int=0,
# 		debug:bool=False
# 	)->Union[list,Mapping]:

# 	by_descr=isinstance(match_description,str)
# 	by_metadata=isinstance(match_metadata,(bytes,bytearray))

# 	match_one=(by_descr or by_metadata)

# 	boot_order:list=get_evar_BootOrder(
# 		fun_GetFwEnVarW,
# 		raw_only=detail_level,
# 		debug=debug
# 	)
# 	if len(boot_order)==0:
# 		if not match_one:
# 			return {}
# 		return []

# 	raw_description:Optional[bytes]=None
# 	by_descr=isinstance(match_description,str)
# 	if by_descr:
# 		raw_description=build_efi_elo_Description(match_description)

# 	raw_metadata:Optional[Union[bytes,bytearray]]=None
# 	if by_metadata:
# 		raw_metadata=match_metadata

# 	if match_one:

# 		for entry_name in boot_order:

# 			entry_data=read_efi_variable(
# 				fun_GetFwEnVarW,
# 				entry_name,
# 				debug=debug
# 			)
# 			if entry_data is None:
# 				break

			








# 	if detail_level>0:

# 		boot_order_ex=[]

# 		for entry_name in boot_order:

# 			entry_data=read_efi_variable(
# 				fun_GetFwEnVarW,
# 				entry_name,
# 				debug=debug
# 			)
# 			if entry_data is None:
# 				break

# 			if detail_level==1:

# 				pass





# 		return boot_order_ex


# 	return boot_order



def util_read_FwBootEntry_metadata(
		# fun_GetFwEnVarW:Callable,
		kernel32:Optional[WinDLL],
		entry:Union[str,bytes,bytearray],
		metadata:Optional[Union[bytes,bytearray]]=None,
		debug:bool=False
	)->Union[bool,Optional[bytes],Optional[bytearray]]:

	# Reads the metadata (OptionalData) from a firmware boot entry
	# It works by either providing the entry name (EFI variable name) or the
	# entry data as bytes

	# NOTE:
	# By providing metadata as argument, it will be used to compare with the
	# current OptionalData inside the entry

	is_name=isinstance(entry,str)
	is_data=isinstance(entry,(bytes,bytearray))
	if not (is_name or is_data):
		raise TypeError(
			"An entry name (str) or entry data"
			" (bytes/bytearray) must be provided"
		)

	entry_name:Optional[str]=None
	entry_data:Optional[Union[bytes,bytearray]]=None

	compare=(
		(metadata is not None) and
		isinstance(metadata,(bytes,bytearray))
	)

	if is_name:

		entry_name=entry
		entry_data=read_efi_variable(
			# fun_GetFwEnVarW,
			kernel32,
			entry_name,
			debug=debug
		)
		if entry_data is None:
			if compare:
				return False
			return None

	if is_data:

		entry_data=entry

	entry_data_parsed=parse_efi_EFI_LOAD_OPTION(
		entry_data,
		debug=debug
	)

	optdata=entry_data_parsed.get("optdata")

	if compare:

		if optdata is None:
			return False

		return (optdata==metadata)

	return optdata

def util_read_FwBootEntry_metadata_unsafe(
		# fun_GetFwEnVarW:Callable,
		kernel32:Optional[WinDLL],
		entry:Union[str,bytes,bytearray],
		metadata:Optional[Union[bytes,bytearray]],
		debug:bool=False
	)->Union[bool,Optional[bytes],Optional[bytearray]]:

	# TODO: i must test this at home

	# Reads the metadata (OptionalData) from a firmware boot entry
	# It works by either providing the entry name (EFI variable name) or the
	# entry data as bytes

	# NOTE:
	# By providing metadata as argument, it will be used to compare with the
	# current OptionalData inside the entry

	# NOTE:
	# This is the "unsafe" version of the util_read_FwBootEntry_metadata()
	# function. The difference is that instead of deserializing the entire
	# EFI_LOAD_OPTION, what we do is we skip to the most important parts that are
	# required from the blob

	is_name=isinstance(entry,str)
	is_data=isinstance(entry,(bytes,bytearray))
	if not (is_name or is_data):
		raise TypeError(
			"An entry name (str) or entry data"
			" (bytes/bytearray) must be provided"
		)

	entry_name:Optional[str]=None
	entry_data:Optional[Union[bytes,bytearray]]=None

	compare=(
		(metadata is not None) and
		isinstance(metadata,(bytes,bytearray))
	)

	if is_name:

		entry_name=entry
		entry_data=read_efi_variable(
			# fun_GetFwEnVarW,
			kernel32,
			entry_name,
			debug=debug
		)
		if entry_data is None:
			if compare:
				return False
			return None

	if is_data:

		entry_data=entry

	# Jump to Field 2: FilePathListLength

	offset=4
	readmax=2
	if readmax>len(entry_data[offset:]):
		if compare:
			return False
		return None

	fpl_size=0
	try:
		fpl_size=int.from_bytes(
			entry_data[offset:offset+readmax],
			byteorder="little"
		)
		assert fpl_size>0
	except Exception as exc:
		if debug:
			raise exc
		print(exc)
		if compare:
			return False
		return None

	offset=offset+readmax

	# Jump to Field 3: Description

	readmax=entry_data[offset:].find(_NULLTERM)
	if readmax==-1:
		if compare:
			return False
		return None

	if not readmax%2==0:
		readmax=readmax+1

	if readmax>len(entry_data[offset:]):
		print("error at:",offset)
		if compare:
			return False
		return None

	try:

		# The description itself isn't really required for this function, but the
		# fact that we can read it is proof that the binary blob so far is valid, so
		# why not

		tmp1=entry_data[offset:offset+readmax]
		tmp2=tmp1.decode(_ENC_UTF16LE)
		if debug:
			print("DESCRIPTION:",tmp2)
		assert len(tmp2)>0

	except Exception as exc:
		if debug:
			raise exc
		if compare:
			return False
		return None

	readmax=readmax+len(_NULLTERM)

	# Jump to the end of the FilePathList

	offset=offset+readmax+fpl_size

	if len(entry_data)<offset:
		if debug:
			raise Exception("We got a size problem")
		if compare:
			return False
		return None

	if len(entry_data)==offset:

		print("NO METADATA DETECTED")

		if compare:
			return False

		return None

	optdata=entry_data[offset:]

	if compare:

		return (optdata==metadata)

	return optdata

def util_write_FwBootEntry_metadata(
		# fun_GetFwEnVarW:Callable,
		# fun_SetFwEnvVarExW:Callable,
		kernel32:Optional[WinDLL],
		entry_name:str,
		entry_data:Optional[Union[bytes,bytearray]]=None,
		metadata:Optional[Union[bytes,bytearray]]=None,
		debug:bool=False
	)->bool:

	# Writes new metadata (OptionalData) to a firmware boot entry
	# It works by either providing the entry name (EFI variable name) or the
	# entry data as bytes

	# NOTE:
	# Providing None or an empty byte string wipes the OptionalData

	entry_data_og:Optional[Union[bytes,bytearray]]=entry_data

	if not isinstance(entry_data_og,(bytes,bytearray)):

		entry_data_og=read_efi_variable(
			# fun_GetFwEnVarW,
			kernel32,
			entry_name,
			debug=debug
		)
		if entry_data_og is None:
			print("!!!!!!!")
			return False

	entry_data_parsed=parse_efi_EFI_LOAD_OPTION(
		entry_data_og,
		# name=entry_name
	)

	print(entry_data_parsed.keys())

	fpl_end=entry_data_parsed.get("filepath_list_end")
	if not isinstance(fpl_end,int):
		print("!!!")
		return False

	if not (
			fpl_end>0 and
			fpl_end<len(entry_data_og)
		):
		print("!")
		return False

	entry_data_new:bytes=entry_data_og[0:fpl_end]

	if isinstance(metadata,(bytes,bytearray)):
		entry_data_new=entry_data_new+metadata

	ok=write_efi_variable(
		# fun_SetFwEnvVarExW,
		kernel32,
		entry_name,
		entry_data_new,
		debug=debug
	)

	return ok

def proc_CreateFwBootEntry(

		# Creates a firmware boot entry using a combination of BCDEDIT commands and
		# Windows API functions related to EFI variables

		# NOTE:
		# This function DOES NOT copy the EFI file to the ESP, it only creates the
		# firmware boot entry

		# # (Windows API) GetFirmwareEnvironmentVariableW
		# 	kernel32:Callable,
		# # (Windows API) SetFirmwareEnvironmentVariableExW
		# 	kernel32:Callable,

		kernel32:Optional[WinDLL],

		filepath:str,
		description:str,
		metadata:Optional[bytes]=None,

		set_BootNext:bool=False,
		set_BootOrder_addfirst:bool=False,

		cfg_set_BootNext_and_BootOrder_using_bcdedit:bool=False,
		cfg_set_path_and_desc_using_bcdedit:bool=False,

		debug:bool=False,
		# detailed_output:bool=False,

	)->Mapping:

	fn="main_CreateFwBootEntry()"

	# (1) Copy the Windows firmware boot entry with a temporary description

	tmp_desc=f"BootEntry {token_hex(16)}"

	step=1
	entry_guid=bcdedit_copy(
		description=tmp_desc,
		debug=debug
	)
	if entry_guid is None:

		return {
			"error":(
				"Unable to copy Windows's"
					" firmware boot entry into a new one"
			)
		}

	# (2, 3) Get the name of the new boot entry as Boot####

	step=step+1
	boot_order=get_evar_BootOrder(kernel32)
	if len(boot_order)==0:

		return {
			"error":"Failed to get the current BootOrder",
			"result/entry_desc":tmp_desc,
			"result/entry_guid":entry_guid,
		}

	found=[]
	tmp_desc_bytes=build_efi_elo_Description(tmp_desc)
	for name in boot_order:
		found.append(
			(
				name,
				read_efi_variable(
					kernel32,
					name
				)
			)
		)
		if not isinstance(found[-1][1],bytes):
			found.pop(-1)

		if not found[-1][1].find(tmp_desc_bytes)>0:
			found.pop(-1)

	step=step+1

	if not len(found)==0:

		return {
			"error":(
					"None of the entries found match the temporary"
					" description"
				),
				"result/entry_desc":tmp_desc,
				"result/entry_guid":entry_guid
		}

	if not len(found)==1:

		return {
			"error":(
					"Two or more entries have a description that"
					" match the temporary description"
				),
				"result/entry_desc":tmp_desc,
				"result/entry_guid":entry_guid
		}

	entry_name=found[0][0]

	found.pop()

	print(fn,"03 ENTRY NAME FOUND:",entry_name)

	# (4, 5) Set real filepath and description using BCDEDIT

	if not cfg_set_path_and_desc_using_bcdedit:

		step=step+2

	if cfg_set_path_and_desc_using_bcdedit:

		if debug:
			print(fn,step,"Using BCDEDIT to set the path and description of the new entry")

		step=step+1
		if not bcdedit_set(
				entry_guid,
				"path",
				filepath,
				debug=debug
			):

			return {
				"error":"Unable to set custom path to the new entry",
				"result/entry_desc":tmp_desc,
				"result/entry_guid":entry_guid,
				"result/entry_name":entry_name
			}

			# msg="Failed to set custom path to "+entry_guid
			# if detailed_output:
			# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid])
			# if debug:
			# 	return_result(msg,code=step,prefix=fn,print_only=True)
			# return None

		step=step+1
		if not bcdedit_set(
				entry_guid,
				"description",
				description,
				debug=debug
			):

			return {
				"error":"Unable to set the real description to the new entry",
				"result/entry_desc":tmp_desc,
				"result/entry_guid":entry_guid,
				"result/entry_name":entry_name
			}

			# msg="Failed to change the temporary description for the real description"
			# if detailed_output:
			# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
			# if debug:
			# 	return_result(msg,code=step,prefix=fn,print_only=True)
			# return None

	# (6) Read the boot entry as raw data

	step=step+1
	data_curr:Optional[bytes]=read_efi_variable(
		kernel32,
		entry_name
	)
	if data_curr is None:
		return {
			"error":"Unable to read the entry as a raw EFI variable",
			"result/entry_guid":entry_guid,
			"result/entry_name":entry_name
		}

		# if detailed_output:
		# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
		# if debug:
		# 	return_result(msg,code=step,prefix=fn,print_only=True)
		# return None

	# (7) Parse the current data of the new entry

	step=step+1
	data_curr_parsed:Mapping=parse_efi_EFI_LOAD_OPTION(
		data_curr,
		debug=debug
	)
	if len(data_curr_parsed)==0:
		return {
			"error":"Malformed EFI_LOAD_OPTION",
			"result/entry_guid":entry_guid,
			"result/entry_name":entry_name
		}

		# if detailed_output:
		# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
		# if debug:
		# 	return_result(msg,code=step,prefix=fn,print_only=True)
		# return None

	# (8, 9, 10, 11) Grab data from the deserialized boot entry

	step=step+1
	data_curr_fpl_start=data_curr_parsed.get("filepath_list_start")
	data_curr_fpl_end=data_curr_parsed.get("filepath_list_end")
	ok=isinstance(
		data_curr_parsed.get("filepath_list"),
		list
	)
	if not (
			is_uint32(data_curr_fpl_start) and
			is_uint32(data_curr_fpl_end) and
			ok
		):
		if debug:
			print(
				"is filepath_list a list?",ok,
				"; filepath_list_start =",data_curr_fpl_start,
				"; filepath_list_end =",data_curr_fpl_end
			)

		return {
			"error":"Unable to grab specific data from the entry",
			"result/entry_guid":entry_guid,
			"result/entry_name":entry_name
		}

		# msg=f"Failed to grab parsed data from {entry_name}"
		# if detailed_output:
		# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
		# if debug:
		# 	return_result(msg,code=step,prefix=fn,print_only=True)
		# return None

	step=step+1
	if not len(data_curr_parsed["filepath_list"])>1:
		return {
			"error":(
					"The FilePathList array from the"
					" entry has less than two nodes"
				),
			"result/entry_guid":entry_guid,
			"result/entry_name":entry_name
		}

		# msg=f"The FilePathList from {entry_name} has less than two nodes"
		# if detailed_output:
		# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
		# if debug:
		# 	return_result(msg,code=step,prefix=fn,print_only=True)
		# return None

	step=step+1
	if not (
			isinstance(data_curr_parsed["filepath_list"][-1],dict) and
			isinstance(data_curr_parsed["filepath_list"][-2],dict)
		):
		return {
			"error":(
					"The FilePathList array from the"
					" entry has less than two nodes"
				),
			"result/entry_guid":entry_guid,
			"result/entry_name":entry_name
		}

		# msg=f"The last two nodes in {entry_name}'s FilePathList are not nodes"
		# if detailed_output:
		# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
		# if debug:
		# 	return_result(msg,code=step,prefix=fn,print_only=True)
		# return None

	step=step+1
	if not (
			data_curr_parsed["filepath_list"][-1].get("node_header")==_ELO_NODE_END and
			data_curr_parsed["filepath_list"][-2].get("node_header")==_ELO_NODE_MEDIA_FILEPATH
		):

		return {
			"error":(
					"The last two nodes in the FilePathList"
					" do not contain the required headers"
				),
			"result/entry_guid":entry_guid,
			"result/entry_name":entry_name
		}

		# msg=f"The last two nodes in {entry_name}'s FilePathList do not contain the required headers"
		# if detailed_output:
		# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
		# if debug:
		# 	return_result(msg,code=step,prefix=fn,print_only=True)
		# return None

	# (12) Build the new EFI_LOAD_OPTION payload

	# Field 1 (Attributes)

	data_new=data_curr[:4]

	step=step+1

	if cfg_set_path_and_desc_using_bcdedit:

		data_new=data_new+data_curr[:data_curr_fpl_end]

	if not cfg_set_path_and_desc_using_bcdedit:

		if debug:
			print(fn,step,"Using WinAPI to set the path and description of the new entry")

		n1_size=data_curr_parsed["filepath_list"][-1].get("payload_size")
		n2_size=data_curr_parsed["filepath_list"][-2].get("payload_size")
		if not (
				is_uint32(n1_size) and
				is_uint32(n2_size)
			):

			return {

				"error":(
						"The last two nodes in the"
						" FilePathList have an unknown size"
					),

				"result/entry_guid":entry_guid,
				"result/entry_name":entry_name
			}

			# msg=f"The last two nodes in {entry_name}'s FilePathList have an unknown size"
			# if detailed_output:
			# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
			# if debug:
			# 	return_result(msg,code=step,prefix=fn,print_only=True)
			# return None

		cutoff=n1_size+n2_size
		newelo_fpl_node_media_fpath=build_efi_elo_fpl_node_Media_FilePath(filepath)
		newelo_fpl=data_curr[data_curr_fpl_start:data_curr_fpl_end-cutoff]+newelo_fpl_node_media_fpath+_ELO_NODE_END

		# Field 2 (FilePathListLength)

		newelo_fpl_len=len(newelo_fpl)
		newelo_fpl_len_bytes=newelo_fpl_len.to_bytes(length=2,byteorder="little")
		data_new=data_new+newelo_fpl_len_bytes

		# Field 3 (Description)

		data_new=data_new+build_efi_elo_Description(description)

		# Field 4 (FilePathList)

		data_new=data_new+newelo_fpl

	# Field 5 (OptionalData)

	if isinstance(metadata,bytes):
		data_new=data_new+metadata

	if debug:
		print(
			"\nNEW DATA:",
			parse_efi_EFI_LOAD_OPTION(data_new,debug)
		)

	# (13) Write the new data

	step=step+1
	if not write_efi_variable(
			kernel32,
			entry_name,
			data_new
		):

		return {

			"error":"Unable to write the new OptionalData to the entry",

			"result/entry_guid":entry_guid,
			"result/entry_name":entry_name
		}

		# msg=f"Failed to write the new data to {entry_name}"
		# if detailed_output:
		# 	return return_result(msg,prefix=fn,code=step,as_exc=debug,payload=[entry_guid,entry_name])
		# if debug:
		# 	return_result(msg,code=step,prefix=fn,print_only=True)
		# return None

	# (14, 15) At The End. Set BootOrder and BootNext
	# This is entirely optional

	notes=[]

	step=step+1

	if set_BootNext:

		if cfg_set_BootNext_and_BootOrder_using_bcdedit:

			if debug:
				print(fn,step,"Using BCDEDIT to set BootNext")

			if not bcdedit_fwbs_new(
					entry_guid,
					debug=True
				):
				msg="Failed to set"+entry_guid+"as the NEXT entry to boot"
				notes.append(msg)

		if not cfg_set_BootNext_and_BootOrder_using_bcdedit:

			if debug:
				print(fn,step,"Using WinAPI to set BootNext")

			if not set_evar_BootNext(
					kernel32,
					entry_name,
					debug=debug
				):
				msg=f"Failed to set {entry_name} as the NEXT entry to boot"
				notes.append(msg)

	step=step+1

	if set_BootOrder_addfirst:

		if cfg_set_BootNext_and_BootOrder_using_bcdedit:

			if debug:
				print(fn,step,"Using BCDEDIT to set BootOrder")

			if not bcdedit_fwdo_add1st(
					[entry_guid],
					debug=True
				):
				msg="Failed to set"+entry_guid+"as the FIRST entry to boot"
				notes.append(msg)

		if not cfg_set_BootNext_and_BootOrder_using_bcdedit:

			boot_order.remove(entry_name)
			boot_order_new=[entry_name]
			boot_order_new.extend(boot_order)

			if debug:
				print(fn,step,"Using WinAPI to set BootOrder")

			if not set_evar_BootOrder(
					kernel32,
					boot_order_new,
					debug=debug
				):
				msg=f"Failed to set {entry_name} as the FIRST entry to boot"
				notes.append(msg)

	if debug:
		print(
			fn,"Returns:",
			(entry_name,entry_guid)
		)
		if not len(notes)==0:
			print(fn,"Warnings:",notes)

	# if detailed_output:

	# 	# Returns ( CODE, ENTRY_NAME , ENTRY_GUID , NOTE1, NOTE2 )

	# 	result=[0,entry_name,entry_guid]
	# 	if not len(notes)==0:
	# 		result.extend(notes)
	# 	return tuple(result)

	return {
		"notes":notes,
		"result/entry_guid":entry_guid,
		"result/entry_name":entry_name
	}

# def main_LocateFwBootEntry(

# 		# Locates a firmware boot entry using specific data

# 		# NOTE:
# 		# You must provide at least ONE hint and the result must match all the
# 		# provided hints
# 		# It can only return one result using the Boot#### naming scheme

# 		# (Windows API) GetFirmwareEnvironmentVariableW
# 			fun_GetFwEnVarW:Callable,

# 		# Description
# 			hint_description:Optional[str]=None,
# 		# FPL Media Filepath Node
# 			hint_filepath:Optional[str]=None,
# 		# OptionalData
# 			hint_metadata:Optional[bytes]=None,

# 		# Return the content of the boot entry instead of the name
# 		return_content:bool=False,

# 		debug=False

# 	)->Union[Optional[str],Mapping]:

# 	fn="main_LocateFwBootEntry()"

# 	ph_description=(isinstance(hint_description,str))
# 	ph_filepath=(isinstance(hint_filepath,str))
# 	ph_metadata=(isinstance(hint_metadata,bytes))

# 	# Check 1

# 	if not (
# 			ph_description or
# 			ph_filepath or
# 			ph_metadata
# 		):
# 		if debug:
# 			return_result("Nothing to do?",code=1,prefix=fn,print_only=True)
# 		if return_content:
# 			return {}
# 		return None

# 	matches_found=0
# 	matches_req=0
# 	if ph_description:
# 		matches_req=matches_req+1
# 	if ph_filepath:
# 		matches_req=matches_req+1
# 	if ph_metadata:
# 		matches_req=matches_req+1

# 	# Check 2

# 	boot_order=get_evar_BootOrder(fun_GetFwEnVarW,as_tuple=True)
# 	if boot_order is None:
# 		if debug:
# 			return_result("Boot order not found...?",code=2,prefix=fn,print_only=True)
# 		if return_content:
# 			return {}
# 		return None

# 	# Provided ONLY metadata as hint

# 	found=[]
# 	if (
# 			ph_metadata and
# 			(not ph_description) and
# 			(not ph_filepath)
# 		):

# 		if debug:
# 			print(fn,"NOTE: (after check 2) provided metadata only")

# 		metadata_len=len(hint_metadata)

# 		for name in boot_order:

# 			found.append(
# 				(
# 					name,
# 					get_evar_BootNNNN(
# 						fun_GetFwEnVarW,
# 						name,
# 						raw_only=True
# 					)
# 				)
# 			)

# 			if debug:
# 				print(fn,"Loop:",name,found[-1])

# 			tmp_elosize=len(found[-1][1])
# 			optdata_offset=tmp_elosize-metadata_len

# 			if found[-1][1][optdata_offset:-1]==hint_metadata:
# 				if debug:
# 					print(fn,f"The OptionalData found in {name} matches the given metadata")
# 				break

# 			found.pop(-1)
# 			continue

# 		# Check 3

# 		if not len(found)==1:
# 			if debug:
# 				return_result(
# 					f"Found {len(found)} instead of ONE",
# 					code=3,prefix=fn,
# 					print_only=True
# 				)
# 			if return_content:
# 				return {}
# 			return None

# 		if return_content:

# 			name=found[-1][0]

# 			return parse_efi_EFI_LOAD_OPTION(
# 				found[-1][1],
# 				name=name
# 			)

# 		return found[-1][0]

# 	# One or more hints provided

# 	desc_as_bytes=b""
# 	if ph_description:
# 		desc_as_bytes=build_efi_elo_Description(hint_description)

# 	node_media_fpath=b""
# 	if ph_filepath:
# 		node_media_fpath=build_efi_elo_fpl_node_Media_FilePath(hint_filepath)

# 	for name in boot_order:

# 		matches_found=0
# 		found.append(
# 			(
# 				name,
# 				get_evar_BootNNNN(
# 					fun_GetFwEnVarW,
# 					name,raw_only=True
# 				)
# 			)
# 		)

# 		print(name,found[-1])

# 		if found[-1][1] is None:
# 			found.pop(-1)
# 			continue

# 		if ph_description:
# 			if found[-1][1].find(desc_as_bytes)==-1:
# 				if debug:
# 					print(fn,f"Description not found in {name}")
# 				found.pop(-1)
# 				continue
# 			matches_found=matches_found+1

# 		if ph_filepath:
# 			if found[-1][1].find(node_media_fpath)==-1:
# 				if debug:
# 					print(fn,f"Media FilePath node not found in {name}")
# 				found.pop(-1)
# 				continue
# 			matches_found=matches_found+1

# 		if ph_metadata:
# 			if found[-1][1].find(hint_metadata)==-1:
# 				if debug:
# 					print(fn,f"Metadata (OptionalData) not found in {name}")
# 				found.pop(-1)
# 				continue
# 			matches_found=matches_found+1

# 		if not matches_found==matches_req:
# 			if debug:
# 				print(fn,f"Not enough matches in {name}")
# 			found.pop(-1)
# 			continue

# 		if debug:
# 			print(fn,f"Hints match {name}")

# 	# Check 4

# 	if not len(found)==1:
# 		if debug:
# 			return_result(
# 				f"Found {len(found)} instead of ONE",
# 				code=4,prefix=fn,
# 				print_only=True
# 			)
# 		return None

# 	entry_name=found[-1][0]

# 	if return_content:

# 		entry_data=found[-1][1]

# 		return parse_efi_EFI_LOAD_OPTION(
# 			entry_data,
# 			name=entry_name,
# 			debug=debug
# 		)

# 	if debug:
# 		print(fn,"Returns:",entry_name)

# 	return entry_name

# def main_EditFwBootEntry(

# 		# Edits the filepath, description and/or metadata of an existing boot entry,
# 		# but instead of using BCDEDIT, it uses the Windows API

# 		# (Windows API) GetFirmwareEnvironmentVariableW
# 			fun_GetFwEnVarW:Callable,
# 		# (Windows API) SetFirmwareEnvironmentVariableExW
# 			fun_SetFwEnvVarExW:Optional[Callable],

# 		# Target boot entry (as  Boot####)
# 		boot_entry:str,

# 		# New description (E.L.O. Description)
# 		description:Optional[str]=None,

# 		# New filepath (E.L.O. FPL Media Filepath Node)
# 		filepath:Optional[str]=None,

# 		# New metadata (E.L.O. OptionalData)
# 		metadata:Optional[bytes]=None,

# 		detailed_output:bool=False,
# 		debug=False

# 	)->Union[bool,Mapping]:

# 	fn="main_FwBootEntry_EditMetadata()"

# 	ch_description=isinstance(description,str)
# 	if ch_description:
# 		ch_description=(len(description.strip())>0)

# 	ch_filepath=isinstance(filepath,str)
# 	if ch_filepath:
# 		ch_filepath=(len(filepath.strip())>0)

# 	ch_metadata=isinstance(metadata,bytes)

# 	# (1) YOu at least need to change something

# 	step=1
# 	if not (
# 			ch_description or
# 			ch_filepath or
# 			ch_metadata
# 		):
# 		if detailed_output:
# 			return return_result(
# 				"Nothing to do...?",
# 				prefix=fn,
# 				code=step
# 			)
# 		return False

# 	# (2, 3) Check wether the given boot entry exists

# 	step=step+1
# 	boot_order=get_evar_BootOrder(fun_GetFwEnVarW,debug=debug)
# 	if len(boot_order)==0:
# 		if detailed_output:
# 			return return_result(
# 				"No BootOrder?",
# 				prefix=fn,
# 				code=step
# 			)
# 		return False

# 	if boot_entry not in boot_order:
# 		if detailed_output:
# 			return return_result(
# 				f"{boot_entry} not found in BootOrder",
# 				prefix=fn,
# 				code=step
# 			)
# 		return False

# 	# (4, 5, 6, 7, 8, 9) Read and decode the boot entry as a raw EFI variable

# 	err=False
# 	err_step=0

# 	step=step+1
# 	data_original:Optional[bytes]=read_efi_variable(
# 		fun_GetFwEnVarW,
# 		boot_entry,
# 		debug=debug
# 	)
# 	if data_original is None:
# 		err=True
# 		err_step=step

# 	step=step+1
# 	if not err:
# 		data_parsed=parse_efi_EFI_LOAD_OPTION(data_original,debug=debug)
# 		if len(data_parsed)==0:
# 			err=True
# 			err_step=step

# 	step=step+1
# 	if not err:
# 		curr_description=fix_str(data_parsed.get("description"))
# 		ok=isinstance(data_parsed.get("filepath_list"),list)
# 		if (not ok) or (curr_description is None):
# 			err=True
# 			err_step=step

# 	step=step+1
# 	if not err:
# 		if not len(data_parsed.get("filepath_list"))>1:
# 			err=True
# 			err_step=step

# 	step=step+1
# 	fpl_start:Optional[int]=None
# 	fpl_end:Optional[int]=None
# 	if not err:
# 		fpl_start=data_parsed.get("filepath_list_start")
# 		fpl_end=data_parsed.get("filepath_list_end")
# 		ok1=isinstance(data_parsed["filepath_list"][-1],Mapping)
# 		ok2=isinstance(data_parsed["filepath_list"][-2],Mapping)
# 		if not (
# 				ok1 and ok2 and
# 				is_uint32(fpl_start) and
# 				is_uint32(fpl_end)
# 			):
# 			err=True
# 			err_step=step

# 	step=step+1
# 	nodesize_final:Optional[int]=None
# 	nodesize_media_fpath:Optional[int]=None
# 	if not err:
# 		nodesize_final=data_parsed["filepath_list"][-1].get("payload_size")
# 		nodesize_media_fpath=data_parsed["filepath_list"][-2].get("payload_size")
# 		ok1=data_parsed["filepath_list"][-1].get("node_header")==_ELO_NODE_END
# 		ok2=data_parsed["filepath_list"][-2].get("node_header")==_ELO_NODE_MEDIA_FILEPATH
# 		if not (
# 				ok1 and ok2 and
# 				is_uint32(nodesize_final) and
# 				is_uint32(nodesize_media_fpath)
# 			):
# 			err=True
# 			err_step=step

# 	if err:
# 		if detailed_output:
# 			return return_result(
# 				f"({err_step}) Failed to parse {boot_entry}'s contents",
# 				prefix=fn,
# 				code=step
# 			)
# 		return False

# 	# Get original OptionalData
# 	# curr_opdata=data_original[fpl_end:]

# 	# Build the new FilePathList and get its length

# 	newdata_filepathlist=b""
# 	if not ch_filepath:
# 		newdata_filepathlist=newdata_filepathlist+data_original[fpl_start:fpl_end]
# 	if ch_filepath:
# 		if debug:
# 			print("CHANGING FILEPATH")
# 		tmp=nodesize_media_fpath+nodesize_final
# 		newdata_filepathlist=data_original[fpl_start:fpl_end-tmp]
# 		newdata_filepathlist=newdata_filepathlist+build_efi_elo_fpl_node_Media_FilePath(filepath)
# 		newdata_filepathlist=newdata_filepathlist+_ELO_NODE_END
# 	newdata_fpl_len=len(newdata_filepathlist)

# 	# Start constructing the new payload

# 	# 1 - Header

# 	newdata=data_original[0:4]

# 	# 2 - FilePathListLength

# 	newdata=newdata+newdata_fpl_len.to_bytes(length=2,byteorder="little")

# 	# 3 - Description

# 	if not ch_description:
# 		newdata=newdata+build_efi_elo_Description(curr_description)
# 	if ch_description:
# 		if debug:
# 			print("CHANGING DESCRIPTION")
# 		newdata=newdata+build_efi_elo_Description(description)

# 	# 4 - FilePathList

# 	newdata+newdata+newdata_filepathlist

# 	# 5 - OptionalData

# 	if not ch_metadata:
# 		newdata=newdata+data_original[fpl_end:]
# 	if ch_metadata:
# 		if debug:
# 			print("CHANGING METADATA")
# 		newdata=newdata+metadata

# 	if not isinstance(fun_SetFwEnvVarExW,Callable):
# 		print(
# 			"NEW DATA:",
# 			parse_efi_EFI_LOAD_OPTION(
# 				newdata,
# 				name=boot_entry
# 			)
# 		)
# 		return False

# 	step=step+1
# 	if not write_efi_variable(
# 			fun_SetFwEnvVarExW,
# 			boot_entry,
# 			newdata,
# 			debug=debug
# 		):
# 		if detailed_output:
# 			return return_result(
# 				f"Failed to write the new data to {boot_entry}",
# 				prefix=fn
# 			)
# 		return False

# 	if detailed_output:
# 		return return_result(
# 			"Success",
# 			prefix=fn
# 		)
# 	return True


###############################################################################

if __name__=="__main__":

	# The following test creates a boot entry and tracks

	from WPrivilege import (
		query_proc_priv_info,
		env_gain_extra_priv
	)
	from WUEFI_ctypes import (
		# import_GetFwEnVarW,
		# import_SetFwEnvVarExW
		init_kernel32
	)

	# Make sure the script is being ran as admin

	if not query_proc_priv_info():
		print("Must run as admin")
		exit(1)

	# Gain aditional privileges

	env_gain_extra_priv()

	# Import some functions from WinDLL

	# fun_EFIVarGetter=import_GetFwEnVarW()
	# fun_EFIVarSetter=import_SetFwEnvVarExW()

	# r=main_EditFwBootEntry(fun_EFIVarGetter,fun_EFIVarSetter,"Boot0000",description="Yes",detailed_output=True)
	# print("d",r)
	# exit()


	# bo=get_evar_BootOrder(fun_EFIVarGetter,debug=True)

	# for b in bo:
	# 	bb=read_efi_variable(fun_EFIVarGetter,b)
	# 	if not bb:
	# 		break

	# 	print("\nDATA:",parse_efi_EFI_LOAD_OPTION(bb,name=b))

	k32:WinDLL=init_kernel32()

	entry="Boot0006"

	d=util_read_FwBootEntry_metadata(k32,entry,debug=True)
	print("D =",d)

	print("CUT!")
	exit(0)

	# Parameters

	the_path="\\EFI\\Boot\\systemd-boot-x64.efi"
	the_desc="SystemD Boot"
	the_metadata=b"Installed using WUEFI"
	set_bootnext=True
	set_bootfirst=True

	# Create a boot entry for a bootloader, set it as the next one to boot and as
	# the first one to boot in the new boot order

	result=proc_CreateFwBootEntry(
		# fun_EFIVarGetter,
		# fun_EFIVarSetter,
		k32,
		the_path,
		the_desc,
		set_BootNext=set_bootnext,
		set_BootOrder_addfirst=set_bootfirst,
		debug=True,
		metadata=the_metadata
	)
	print("\nRESULT:",result)

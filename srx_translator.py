import re
import argparse
from datetime import datetime


parser=argparse.ArgumentParser()
parser.add_argument("-f",action="store_true")
parser.add_argument("-i","--input",type=str,required=True)
args=parser.parse_args()
filename= args.input

def open_file(filename):
    with open(f"{filename}","r")as infile:
        content=infile.read()
        return content
    
conx=open_file(filename)
        
def parseHostname(conx):
    regex1=r"hostname\s(\w+-\w+)"
    res1=re.findall(regex1,conx)
    return(res1)

def parseINTZone(conx):
    regex2=r"interface\s\S+(\d\/\d+)\n\s\w+\s(\w+)\n.+\n.ip\saddress\s(\d+\.\d+\.\d+\.\d+)"  
    res2=re.findall(regex2,conx)
    return(res2)

def parseOBJ(conx):
    regex3=r"object\snetwork\s(\w+-\w+)\n\shost\s(\d+\.\d+\.\d+\.\d+)" 
    res3=re.findall(regex3,conx)
    return(res3)

def parseOBJGRONET(conx):
    regex4=r"object-group\s+network\s+(\w+-\w+)"
    res4=re.findall(regex4,conx)
    return(res4)

def parseNRTOBJHOST(conx):
    regex5=r"network-object\s+host\s+(\d+\.\d+\.\d+\.\d+)"
    res5=re.findall(regex5,conx)
    return(res5)

def parseACCLIST(conx):
    regex6=r"access-list\s+(\S+)\s+extended\s+\w+\s+\w+\s+\w+\s+host\s+(\d+\.\d+\.\d+\.\d+)(?:\s+eq\s+(\d+))?"
    res6=re.findall(regex6,conx)
    return(res6)

def parseSTATICROU(conx):
    regex7=r"route\s\S+\s(\d+\.\d+\.\d+\.\d+)\s(\d+\.\d+\.\d+\.\d+)\s(\d+\.\d+\.\d+\.\d+)"
    res7=re.findall(regex7,conx)
    return(res7)

out1=parseHostname(conx)
out2=parseINTZone(conx)
out3=parseOBJ(conx)
out4=parseOBJGRONET(conx)
out5=parseNRTOBJHOST(conx)
out6=parseACCLIST(conx)
out7=parseSTATICROU(conx)


# Prefix Mapping Func :
def mask_to_prefix(mask):
    parts = mask.split(".")   
    bin_values = []           
    
    for p in parts:
        int1 = int(p)                 
        bin_values.append(bin(int1)) 
    
    binary_num = "".join(bin_values) 
    
    counter = 0
    for bit in binary_num:
        if bit == "1":
            counter += 1
    
    return counter  

mask_values=[]
for num in out7 :
   mask_values.append(num[1])

prefixes=[]
for mask in mask_values:
    prefixes.append(mask_to_prefix(mask))



# Mapping of Interfaces :
interfaces=[]
for val1 in out2:
   interfaces.append(f"set interfaces ge-{val1[0]} unit 0 family inet address {val1[2]}")
   if val1[1]=="outside":
       zone_name="untrust"
   elif val1[1]=="inside":
       zone_name="trust"
   interfaces.append(f"set security zones security-zone {zone_name} interfaces ge-{val1[0]}")

cli_INTERFACE="\n".join(interfaces)


# Mapping of Objects :
objects=[]
for val2 in out3:
    objects.append(f"set security address-book global address {val2[0]} {val2[1]}/32") 

cli_objects="\n".join(objects)    

# Mpping of Obj-Group :
objgroups=[]
for obj in out4:
    for host in out5:
        objgroups.append(f"set security address-book global address-set {obj} {host}")

cli_obj_group="\n".join(objgroups)
   
#Mapping of Access-lists :
access_lists=[]
for acc in out6:
    if acc[2]=="80":
        access_lists.append(f"set security policies from-zone untrust to-zone trust policy {acc[0]} match source-address any destination-address {acc[1]} application junos-http")
    elif acc[2]=="443":
        access_lists.append(f"set security policies from-zone untrust to-zone trust policy {acc[0]} match source-address any destination-address {acc[1]} application junos-https")
    elif acc[2]=="":
        access_lists.append(f"set security policies from-zone untrust to-zone trust policy {acc[0]} match source-address any destination-address {acc[1]} application junos-icmp")
    elif acc[2]=="22":
        access_lists.append(f"set security policies from-zone untrust to-zone trust policy {acc[0]} match source-address any destination-address {acc[1]} application junos-ssh")
    elif acc[2]=="587":
        access_lists.append(f"set applications application smtp-subprogram protocol tcp destination-port 587 \nset security policies from-zone untrust to-zone trust policy {acc[0]} match source-address any destination-address {acc[1]} application junos-smtp-subprogram")
    elif acc[2]=="53":
        access_lists.append(f"set security policies from-zone untrust to-zone trust policy {acc[0]} match source-address any destination-address {acc[1]} application junos-DNS-UDP")
    elif acc[2]=="123":
        access_lists.append(f"nset security policies from-zone untrust to-zone trust policy {acc[0]} match source-address any destination-address {acc[1]} application junos-ntp")
    elif acc[2]=="25":
        access_lists.append(f"set security policies from-zone untrust to-zone trust policy {acc[0]} match source-address any destination-address {acc[1]} application junos-smtp")
        
cli_Acc_List="\n".join(access_lists)  

# Mapping static_Routes :
static_routes=[]
for index,elemnt in enumerate(out7):
    static_routes.append(f"set routing-options static route {elemnt[0]}/{prefixes[index]} next-hop {elemnt[2]}")
        

cli_Static_Route="\n".join(static_routes)

def concatinateFile():
    cont1= f"{cli_INTERFACE}\n\n{cli_objects}\n\n{cli_obj_group}\n\n{cli_Acc_List}\n\n{cli_Static_Route}\n"
    return cont1
output=concatinateFile()    

if args.f :
    with open (f"OUTPUT{datetime.now().strftime("%Y%M%m%d_%H%M%S")}.txt","w")as out :
        out.write(output)
else:
    print(output)
        

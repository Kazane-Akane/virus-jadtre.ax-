package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"unsafe"
)

// 常量定义
const (
	GENERIC_READ         = 0x80000000
	GENERIC_WRITE        = 0x40000000
	OPEN_EXISTING        = 3
	FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
	FILE_FLAG_WRITE_THROUGH   = 0x80000000
	FILE_BEGIN           = 0
)

// PE头信息结构
type PEHeadInfo struct {
	SectionCountData   []byte
	OEPAddressData     []byte
	AddressLengthData  []byte
	SectionCountOffset int32
	OEPAddressOffset   int32
	AddressLengthOffset int32
}

// 病毒感染信息
type VirusInfo struct {
	InfectedEntryPoint    int32
	InfectedEntrySize     int32
	InfectedEPSectionAddr int32
	VirusCodeAddr         int32
	VirusCodeSize         int32
	OriginalOEPAddress    int32
}

// 病毒特征码
var (
	VirusFeatureCode = []byte{85, 139, 236, 129, 236, 108, 1, 0, 0, 51, 192, 83, 86, 87, 137, 69, 220}
	OriginalOEPFeatureCode = []byte{137, 69, 252, 100, 161, 48, 0, 0, 0, 137, 69, 216, 139, 69, 252}
	OriginalOEPJmpFeatureCode = []byte{141, 133, 148, 254, 255, 255, 80, 255, 85, 244, 95, 94, 91, 201, 195}
)

func VirusScanKill(scanFile string) int {
	var X int
	var hFile uintptr
	var fSize int64
	var addr int32
	var headData []byte
	var numberSize uint32
	var isInfect int
	var OEPAddr int32
	var virusFeatureCodeAddr int32
	var virusFeatureCodeSize int32
	var virusFeatureBuffer []byte
	var originalOEPAddress int32
	var originalOEPFeatureAddr int32
	var PEHeadAddr int32
	var PEHeadData []byte
	var PEHeadInfoObj PEHeadInfo
	var EPnumber int32
	var EPAddr int32
	var EP_buffer []byte
	var EPLen int32
	var buffer []byte
	var V_Size int32
	var V_Addr int32
	var virusInfo VirusInfo

	// 打开文件
	hFile, err := openFile(scanFile, GENERIC_READ|GENERIC_WRITE, 0, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN|FILE_FLAG_WRITE_THROUGH)
	if err != nil {
		OutText("文件打开失败，有可能是文件被占用。")
		return 0
	}
	defer closeFile(hFile)

	// 获取文件大小
	fSize, err = getFileSize(hFile)
	if err != nil {
		OutText("获取文件大小失败")
		return 0
	}

	// 读取文件头
	headData = make([]byte, 64)
	_, err = setFilePointer(hFile, 0, FILE_BEGIN)
	if err != nil {
		OutText("设置文件指针失败")
		return 0
	}

	numberSize, err = readFile(hFile, headData)
	if err != nil {
		OutText("读取文件头失败")
		return 0
	}

	// 判断文件头是不是 MZ 开头
	if len(headData) < 2 || headData[0] != 0x4D || headData[1] != 0x5A {
		OutText("该程序非可执行文件或动态链接库文件")
		return 0
	}

	// 读取PE头地址
	if len(headData) < 64 {
		OutText("文件头数据不足")
		return 0
	}
	PEHeadAddr = int32(binary.LittleEndian.Uint32(headData[60:64]))

	// 读取PE头数据
	PEHeadData = make([]byte, 2048)
	_, err = setFilePointer(hFile, int64(PEHeadAddr), FILE_BEGIN)
	if err != nil {
		OutText("设置PE头指针失败")
		return 0
	}

	numberSize, err = readFile(hFile, PEHeadData)
	if err != nil {
		OutText("读取PE头数据失败")
		return 0
	}

	// 判断是否有PE头
	if len(PEHeadData) < 2 || PEHeadData[0] != 0x50 || PEHeadData[1] != 0x45 {
		OutText("无法正常读取到程序的PE头结构数据")
		return 0
	}

	// 初始化PE头信息
	PEHeadInfoObj.SectionCountData = make([]byte, 4)
	PEHeadInfoObj.OEPAddressData = make([]byte, 4)
	PEHeadInfoObj.AddressLengthData = make([]byte, 4)

	PEHeadInfoObj.SectionCountOffset = PEHeadAddr + 6
	PEHeadInfoObj.OEPAddressOffset = PEHeadAddr + 40
	PEHeadInfoObj.AddressLengthOffset = PEHeadAddr + 80

	OutText(fmt.Sprintf("PE区段数偏移地址: 0x%X", PEHeadInfoObj.SectionCountOffset))
	OutText(fmt.Sprintf("PE入口地址偏移地址: 0x%X", PEHeadInfoObj.OEPAddressOffset))
	OutText(fmt.Sprintf("PE入口地址长度偏移地址: 0x%X", PEHeadInfoObj.AddressLengthOffset))

	// 读取PE头信息
	if len(PEHeadData) >= 7 {
		copy(PEHeadInfoObj.SectionCountData, PEHeadData[6:7])
	}
	if len(PEHeadData) >= 44 {
		copy(PEHeadInfoObj.OEPAddressData, PEHeadData[40:44])
	}
	if len(PEHeadData) >= 84 {
		copy(PEHeadInfoObj.AddressLengthData, PEHeadData[80:84])
	}

	EPnumber = int32(PEHeadInfoObj.SectionCountData[0])
	OEPAddr = int32(binary.LittleEndian.Uint32(PEHeadInfoObj.OEPAddressData))
	EPAddr = int32(binary.LittleEndian.Uint32(PEHeadInfoObj.AddressLengthData))

	EPLen = 249
	OutText("------------------------------------------------------------------------")
	OutText(fmt.Sprintf("EP段个数：%d", EPnumber))

	// 遍历每个EP区段
	for X = 1; X <= int(EPnumber); X++ {
		if len(PEHeadData) < int(EPLen)+40 {
			break
		}
		
		EP_buffer = PEHeadData[EPLen-1 : EPLen-1+40]

		// 读取区段大小和地址
		if len(EP_buffer) >= 13 {
			V_Size = int32(binary.LittleEndian.Uint32(EP_buffer[8:12]))
			V_Addr = int32(binary.LittleEndian.Uint32(EP_buffer[12:16]))
		}

		// 最后一个区段，获取病毒感染信息
		if X == int(EPnumber) {
			if len(EP_buffer) >= 25 {
				virusFeatureCodeAddr = int32(binary.LittleEndian.Uint32(EP_buffer[20:24]))
			}
			if len(EP_buffer) >= 21 {
				virusFeatureCodeSize = int32(binary.LittleEndian.Uint32(EP_buffer[16:20]))
			}
		}

		OutText(fmt.Sprintf("EP段偏移：0x%X - EP段大小：0x%X", V_Addr, V_Size))
		EPLen += 40
	}

	isInfect = 0
	OutText("------------------------------------------------------------------------")

	// 读取病毒特征码区域
	if virusFeatureCodeSize > 0 {
		virusFeatureBuffer = make([]byte, virusFeatureCodeSize)
		_, err = setFilePointer(hFile, int64(virusFeatureCodeAddr), FILE_BEGIN)
		if err != nil {
			OutText("设置病毒特征码指针失败")
			return 0
		}

		numberSize, err = readFile(hFile, virusFeatureBuffer)
		if err != nil {
			OutText("读取病毒特征码失败")
			return 0
		}

		// 检查病毒特征码
		if len(virusFeatureBuffer) >= len(VirusFeatureCode) {
			match := true
			for i := 0; i < len(VirusFeatureCode); i++ {
				if virusFeatureBuffer[i] != VirusFeatureCode[i] {
					match = false
					break
				}
			}
			
			if match {
				isInfect = 1
				// 查找原始OEP特征码
				addrIndex := findBytes(virusFeatureBuffer, OriginalOEPFeatureCode)
				if addrIndex != -1 {
					if len(virusFeatureBuffer) >= addrIndex+31 {
						buffer = virusFeatureBuffer[addrIndex+26 : addrIndex+30]
						originalOEPFeatureAddr = int32(binary.LittleEndian.Uint32(buffer))
						
						if originalOEPFeatureAddr != 0 {
							// 查找原始OEP跳转特征码
							addrIndex = findBytes(virusFeatureBuffer, OriginalOEPJmpFeatureCode)
							if addrIndex > -1 {
								addrIndex += len(OriginalOEPJmpFeatureCode) + 1
								originalOEPAddress = GetOEPAddr(originalOEPFeatureAddr, OEPAddr+int32(addrIndex))
								
								virusInfo.InfectedEntryPoint = OEPAddr
								virusInfo.InfectedEntrySize = OEPAddr - EPAddr
								virusInfo.InfectedEPSectionAddr = PEHeadAddr + EPLen - 41
								virusInfo.VirusCodeAddr = virusFeatureCodeAddr
								virusInfo.VirusCodeSize = virusFeatureCodeSize
								virusInfo.OriginalOEPAddress = originalOEPAddress

								OutText(fmt.Sprintf("感染EP段地址：0x%X", virusInfo.InfectedEPSectionAddr))
								OutText(fmt.Sprintf("感染入口点：0x%X", virusInfo.InfectedEntryPoint))
								OutText(fmt.Sprintf("感染入口点大小：0x%X", virusInfo.InfectedEntrySize))
								OutText(fmt.Sprintf("感染代码地址：0x%X", virusInfo.VirusCodeAddr))
								OutText(fmt.Sprintf("感染代码大小：%d (0x%X)", virusInfo.VirusCodeSize, virusInfo.VirusCodeSize))
								OutText("------------------------------------------------------------------------")
								OutText(fmt.Sprintf("原始OEP入口地址：0x%X", virusInfo.OriginalOEPAddress))
							}
						}
					}
				}
				OutText("------------------------------------------------------------------------")
				OutText("发现感染病毒段")
			}
		}
	}

	// 修复阶段
	if isInfect == 1 {
		OutText("------------------------------------------------------------------------")
		
		// 修复EP区段个数
		OutText(fmt.Sprintf("正在修复EP区段个数：0x%X", PEHeadInfoObj.SectionCountOffset))
		EPnumber = EPnumber - 1
		_, err = setFilePointer(hFile, int64(PEHeadInfoObj.SectionCountOffset), FILE_BEGIN)
		if err != nil {
			OutText("设置区段数指针失败")
			return 0
		}
		
		sectionCountBytes := []byte{byte(EPnumber)}
		_, err = writeFile(hFile, sectionCountBytes)
		if err != nil {
			OutText("修复区段数失败")
			return 0
		}

		// 修复OEP
		OutText(fmt.Sprintf("正在修复入口点地址：0x%X", PEHeadInfoObj.OEPAddressOffset))
		_, err = setFilePointer(hFile, int64(PEHeadInfoObj.OEPAddressOffset), FILE_BEGIN)
		if err != nil {
			OutText("设置入口点指针失败")
			return 0
		}
		
		oepBytes := make([]byte, 4)
		binary.LittleEndian.PutUint32(oepBytes, uint32(originalOEPAddress))
		_, err = writeFile(hFile, oepBytes)
		if err != nil {
			OutText("修复入口点失败")
			return 0
		}

		// 修复EP段长度
		OutText(fmt.Sprintf("正在修复EP区段长度：0x%X", PEHeadInfoObj.AddressLengthOffset))
		_, err = setFilePointer(hFile, int64(PEHeadInfoObj.AddressLengthOffset), FILE_BEGIN)
		if err != nil {
			OutText("设置区段长度指针失败")
			return 0
		}
		
		_, err = writeFile(hFile, PEHeadInfoObj.OEPAddressData)
		if err != nil {
			OutText("修复区段长度失败")
			return 0
		}

		// 填充00到被新增的感染EP段
		OutText(fmt.Sprintf("正在删除新增的感染PE段：0x%X", virusInfo.InfectedEPSectionAddr))
		buffer = make([]byte, 40)
		_, err = setFilePointer(hFile, int64(virusInfo.InfectedEPSectionAddr), FILE_BEGIN)
		if err != nil {
			OutText("设置感染段指针失败")
			return 0
		}
		
		_, err = writeFile(hFile, buffer)
		if err != nil {
			OutText("删除感染段失败")
			return 0
		}

		// 删除程序尾部感染的数据
		OutText(fmt.Sprintf("正在删除程序尾部感染数据：0x%X", virusInfo.VirusCodeAddr))
		err = truncateFile(hFile, int64(virusInfo.VirusCodeAddr))
		if err != nil {
			OutText("删除感染数据失败")
			return 0
		}

		OutText("------------------------------------------------------------------------")
		OutText("正在校验程序的入口点...")

		buffer = make([]byte, 4)
		_, err = setFilePointer(hFile, int64(PEHeadInfoObj.OEPAddressOffset), FILE_BEGIN)
		if err != nil {
			OutText("设置校验指针失败")
			return 0
		}
		
		numberSize, err = readFile(hFile, buffer)
		if err != nil {
			OutText("读取校验数据失败")
			return 0
		}

		repairedOEP := int32(binary.LittleEndian.Uint32(buffer))
		if repairedOEP == originalOEPAddress {
			OutText(fmt.Sprintf("修复入口点地址：0x%X\n原始入口点地址：0x%X", repairedOEP, originalOEPAddress))
			OutText("------------------------------------------------------------------------")
			OutText("修复成功")
			return 2
		} else {
			OutText("修复失败，可能还有其他的问题需要解决。")
			return 0
		}
	}

	if isInfect == 0 {
		OutText("未发现感染病毒段")
	}

	return 1
}

func GetOEPAddr(intVal int32, address int32) int32 {
	return intVal + address + 5
}

func OutText(str string) {
	fmt.Println(str)
}

// 辅助函数 - 查找字节集
func findBytes(data []byte, pattern []byte) int {
	if len(pattern) == 0 || len(data) < len(pattern) {
		return -1
	}
	
	for i := 0; i <= len(data)-len(pattern); i++ {
		match := true
		for j := 0; j < len(pattern); j++ {
			if data[i+j] != pattern[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// Windows API 包装函数
func openFile(filename string, desiredAccess uint32, shareMode uint32, creationDisposition uint32, flagsAndAttributes uint32) (uintptr, error) {
	file, err := os.OpenFile(filename, os.O_RDWR, 0644)
	if err != nil {
		return 0, err
	}
	return uintptr(unsafe.Pointer(file)), nil
}

func closeFile(handle uintptr) error {
	file := (*os.File)(unsafe.Pointer(handle))
	return file.Close()
}

func getFileSize(handle uintptr) (int64, error) {
	file := (*os.File)(unsafe.Pointer(handle))
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func setFilePointer(handle uintptr, distanceToMove int64, moveMethod uint32) (int64, error) {
	file := (*os.File)(unsafe.Pointer(handle))
	_, err := file.Seek(distanceToMove, int(moveMethod))
	if err != nil {
		return 0, err
	}
	return distanceToMove, nil
}

func readFile(handle uintptr, buffer []byte) (uint32, error) {
	file := (*os.File)(unsafe.Pointer(handle))
	n, err := file.Read(buffer)
	if err != nil && err != io.EOF {
		return 0, err
	}
	return uint32(n), nil
}

func writeFile(handle uintptr, data []byte) (uint32, error) {
	file := (*os.File)(unsafe.Pointer(handle))
	n, err := file.Write(data)
	if err != nil {
		return 0, err
	}
	return uint32(n), nil
}

func truncateFile(handle uintptr, size int64) error {
	file := (*os.File)(unsafe.Pointer(handle))
	return file.Truncate(size)
}

// 示例使用
func main() {
	if len(os.Args) < 2 {
		fmt.Println("使用方法: program.exe <文件名>")
		return
	}
	
	result := VirusScanKill(os.Args[1])
	switch result {
	case 0:
		fmt.Println("清除感染代码失败")
	case 1:
		fmt.Println("无感染代码")
	case 2:
		fmt.Println("已经清除感染代码成功")
	}
}

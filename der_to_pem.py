import os
import base64
import argparse
from typing import Optional, Tuple

class CertificateConverter:
    """
    证书格式转换器：将DER格式转换为PEM格式
    支持X.509证书和CRL证书撤销列表
    """
    
    PEM_TYPES = {
        'CERTIFICATE': '-----BEGIN CERTIFICATE-----',
        'CRL': '-----BEGIN X509 CRL-----',
        'PRIVATE KEY': '-----BEGIN PRIVATE KEY-----',
        'PUBLIC KEY': '-----BEGIN PUBLIC KEY-----'
    }
    
    @staticmethod
    def der_to_pem(der_data: bytes, pem_type: str = 'CERTIFICATE') -> str:
        """
        将DER格式的二进制数据转换为PEM格式的字符串
        
        Args:
            der_data: DER格式的二进制数据
            pem_type: PEM类型，可选值：CERTIFICATE, CRL, PRIVATE KEY, PUBLIC KEY
            
        Returns:
            PEM格式的证书字符串
            
        Raises:
            ValueError: 如果指定的PEM类型无效
        """
        if pem_type not in CertificateConverter.PEM_TYPES:
            valid_types = ', '.join(CertificateConverter.PEM_TYPES.keys())
            raise ValueError(f"无效的PEM类型。可选类型：{valid_types}")
        
        # 对DER数据进行base64编码
        base64_encoded = base64.b64encode(der_data).decode('utf-8')
        
        # 将base64字符串分割为每行64个字符
        lines = [base64_encoded[i:i+64] for i in range(0, len(base64_encoded), 64)]
        
        # 构建PEM格式
        begin_line = CertificateConverter.PEM_TYPES[pem_type]
        end_line = begin_line.replace('BEGIN', 'END')
        
        pem_lines = [begin_line] + lines + [end_line]
        return '\n'.join(pem_lines)
    
    @staticmethod
    def detect_certificate_type(der_data: bytes) -> Optional[str]:
        """
        尝试自动检测DER数据的证书类型
        
        Args:
            der_data: DER格式的二进制数据
            
        Returns:
            检测到的证书类型，或None如果无法检测
        """
        try:
            # 简单的类型检测，检查常见的证书标识符
            if b'\x30\x82' in der_data[:4]:
                # 检查是否是CRL
                if b'\x30\x82' in der_data[:4] and b'\x0A\x01\x01' in der_data[:20]:
                    return 'CRL'
                # 检查是否是证书
                elif b'\x30\x82' in der_data[:4] and b'\x06\x03\x55\x04\x03' in der_data[:20]:
                    return 'CERTIFICATE'
        except:
            pass
        
        return None
    
    @staticmethod
    def convert_file(input_path: str, output_path: str, pem_type: str = 'CERTIFICATE',
                    auto_detect: bool = True) -> Tuple[bool, str]:
        """
        将DER格式的文件转换为PEM格式
        
        Args:
            input_path: 输入DER文件路径
            output_path: 输出PEM文件路径
            pem_type: PEM类型
            auto_detect: 是否自动检测证书类型
            
        Returns:
            (成功标志, 消息)
        """
        try:
            # 读取DER文件
            if not os.path.exists(input_path):
                return False, f"错误：输入文件不存在 - {input_path}"
            
            with open(input_path, 'rb') as f:
                der_data = f.read()
            
            if not der_data:
                return False, "错误：输入文件为空"
            
            # 自动检测证书类型
            detected_type = None
            if auto_detect:
                detected_type = CertificateConverter.detect_certificate_type(der_data)
                if detected_type:
                    pem_type = detected_type
                    print(f"自动检测到证书类型：{pem_type}")
            
            # 转换为PEM格式
            pem_data = CertificateConverter.der_to_pem(der_data, pem_type)
            
            # 写入输出文件
            with open(output_path, 'w') as f:
                f.write(pem_data)
            
            return True, f"成功转换文件：{input_path} -> {output_path}"
            
        except Exception as e:
            return False, f"转换失败：{str(e)}"

def main():
    parser = argparse.ArgumentParser(description='将DER格式的证书/CRL转换为PEM格式')
    parser.add_argument('input', help='输入DER文件路径')
    parser.add_argument('output', help='输出PEM文件路径')
    parser.add_argument('--type', '-t', choices=['CERTIFICATE', 'CRL', 'PRIVATE KEY', 'PUBLIC KEY'],
                       default='CERTIFICATE', help='PEM格式类型（默认：CERTIFICATE）')
    parser.add_argument('--no-auto-detect', action='store_true',
                       help='禁用自动证书类型检测')
    parser.add_argument('--overwrite', '-f', action='store_true',
                       help='覆盖已存在的输出文件')
    
    args = parser.parse_args()
    
    # 检查输出文件是否已存在
    if os.path.exists(args.output) and not args.overwrite:
        print(f"错误：输出文件已存在 - {args.output}")
        print("使用 -f/--overwrite 参数强制覆盖")
        exit(1)
    
    # 执行转换
    converter = CertificateConverter()
    success, message = converter.convert_file(
        args.input,
        args.output,
        args.type,
        not args.no_auto_detect
    )
    
    print(message)
    exit(0 if success else 1)

if __name__ == '__main__':
    main()
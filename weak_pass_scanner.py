#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import json
import logging
import os
import socket
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from enum import Enum
from typing import List, Tuple, Optional, Dict, Any

import paramiko
import pymysql
import redis


class ConnectionResult(Enum):
    SUCCESS = "success"
    AUTH_FAILED = "auth_failed"
    NETWORK_ERROR = "network_error"
    PROTOCOL_ERROR = "protocol_error"
    TIMEOUT = "timeout"


class RDPConnectionError(Exception):
    pass


class RDPCredentialError(Exception):
    pass


class ProtocolScanner:
    """各种协议的登录验证器"""
    
    def __init__(self, timeout: int = 5, logger: Optional[logging.Logger] = None):
        self.timeout = timeout
        self.logger = logger if logger else logging.getLogger(__name__)
    
    def test_ssh(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
        """测试SSH连接
        
        Returns:
            元组 (结果类型, 详细信息)
        """
        try:
            ssh_client = paramiko.SSHClient()
            ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh_client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout
            )
            ssh_client.close()
            return ConnectionResult.SUCCESS, "SSH登录成功"
        except paramiko.AuthenticationException:
            return ConnectionResult.AUTH_FAILED, "SSH认证失败"
        except paramiko.SSHException as e:
            return ConnectionResult.PROTOCOL_ERROR, f"SSH协议错误: {e}"
        except socket.timeout:
            return ConnectionResult.TIMEOUT, f"SSH连接超时 ({self.timeout}秒)"
        except socket.error as e:
            return ConnectionResult.NETWORK_ERROR, f"SSH网络错误: {e}"
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"SSH未知错误: {e}"
    
    def test_mysql(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
        """测试MySQL连接
        
        Returns:
            元组 (结果类型, 详细信息)
        """
        try:
            connection = pymysql.connect(
                host=host,
                port=port,
                user=username,
                password=password,
                connect_timeout=self.timeout,
                cursorclass=pymysql.cursors.DictCursor
            )
            connection.close()
            return ConnectionResult.SUCCESS, "MySQL登录成功"
        except pymysql.err.OperationalError as e:
            err_str = str(e)
            if "Access denied" in err_str or "using password" in err_str:
                return ConnectionResult.AUTH_FAILED, f"MySQL认证失败: {e}"
            elif "Can't connect" in err_str or "Connection refused" in err_str:
                return ConnectionResult.NETWORK_ERROR, f"MySQL网络错误: {e}"
            elif "timeout" in err_str.lower():
                return ConnectionResult.TIMEOUT, f"MySQL连接超时: {e}"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"MySQL操作错误: {e}"
        except socket.timeout:
            return ConnectionResult.TIMEOUT, f"MySQL连接超时 ({self.timeout}秒)"
        except socket.error as e:
            return ConnectionResult.NETWORK_ERROR, f"MySQL网络错误: {e}"
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"MySQL未知错误: {e}"
    
    def test_redis(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
        """测试Redis连接
        
        Returns:
            元组 (结果类型, 详细信息)
        """
        try:
            r = redis.Redis(
                host=host,
                port=port,
                password=password if password else None,
                decode_responses=True,
                socket_timeout=self.timeout,
                socket_connect_timeout=self.timeout
            )
            r.ping()
            r.close()
            return ConnectionResult.SUCCESS, "Redis登录成功"
        except redis.AuthenticationError:
            return ConnectionResult.AUTH_FAILED, "Redis认证失败"
        except redis.ResponseError as e:
            err_str = str(e)
            if "NOAUTH" in err_str or "wrong password" in err_str.lower():
                return ConnectionResult.AUTH_FAILED, f"Redis认证失败: {e}"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"Redis协议错误: {e}"
        except redis.ConnectionError as e:
            if "timeout" in str(e).lower():
                return ConnectionResult.TIMEOUT, f"Redis连接超时: {e}"
            else:
                return ConnectionResult.NETWORK_ERROR, f"Redis连接错误: {e}"
        except socket.timeout:
            return ConnectionResult.TIMEOUT, f"Redis连接超时 ({self.timeout}秒)"
        except socket.error as e:
            return ConnectionResult.NETWORK_ERROR, f"Redis网络错误: {e}"
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"Redis未知错误: {e}"
    
    def test_ftp(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
        """测试FTP连接
        
        Returns:
            元组 (结果类型, 详细信息)
        """
        import ftplib
        try:
            ftp = ftplib.FTP()
            ftp.connect(host, port, timeout=self.timeout)
            ftp.login(username, password)
            ftp.quit()
            return ConnectionResult.SUCCESS, "FTP登录成功"
        except ftplib.error_perm as e:
            err_str = str(e)
            if "530" in err_str or "Login incorrect" in err_str:
                return ConnectionResult.AUTH_FAILED, f"FTP认证失败: {e}"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"FTP权限错误: {e}"
        except ftplib.all_errors as e:
            err_str = str(e)
            if "timed out" in err_str or "timeout" in err_str.lower():
                return ConnectionResult.TIMEOUT, f"FTP连接超时: {e}"
            elif "refused" in err_str or "unreachable" in err_str:
                return ConnectionResult.NETWORK_ERROR, f"FTP网络错误: {e}"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"FTP错误: {e}"
        except socket.timeout:
            return ConnectionResult.TIMEOUT, f"FTP连接超时 ({self.timeout}秒)"
        except socket.error as e:
            return ConnectionResult.NETWORK_ERROR, f"FTP网络错误: {e}"
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"FTP未知错误: {e}"
    
    def test_rdp(self, host: str, port: int, username: str, password: str) -> Tuple[ConnectionResult, str]:
        """测试RDP连接
        
        实现RDP协议的基本握手和认证检测
        
        Returns:
            元组 (结果类型, 详细信息)
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            try:
                sock.connect((host, port))
            except socket.timeout:
                return ConnectionResult.TIMEOUT, f"RDP连接超时 ({self.timeout}秒)"
            except socket.error as e:
                return ConnectionResult.NETWORK_ERROR, f"RDP网络错误: {e}"
            
            try:
                result, message = self._rdp_handshake_and_auth(sock, username, password)
                sock.close()
                return result, message
            except socket.timeout:
                sock.close()
                return ConnectionResult.TIMEOUT, f"RDP协议交换超时 ({self.timeout}秒)"
            except socket.error as e:
                sock.close()
                return ConnectionResult.NETWORK_ERROR, f"RDP网络错误: {e}"
            except Exception as e:
                sock.close()
                return ConnectionResult.PROTOCOL_ERROR, f"RDP协议错误: {e}"
                
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, f"RDP未知错误: {e}"
    
    def _rdp_handshake_and_auth(self, sock: socket.socket, username: str, password: str) -> Tuple[ConnectionResult, str]:
        """
        执行RDP握手和基本认证检测
        
        注意：这是一个简化的RDP握手实现，用于检测基本的连接和认证状态
        完整的RDP认证需要更复杂的实现，包括NLA (Network Level Authentication)
        """
        try:
            tpkt_header = self._build_tpkt_header(11)
            x224_connection_request = self._build_x224_connection_request()
            initial_pdu = tpkt_header + x224_connection_request
            sock.sendall(initial_pdu)
            
            response = sock.recv(1024)
            if len(response) < 4:
                return ConnectionResult.PROTOCOL_ERROR, "RDP响应太短"
            
            tpkt_version = response[0]
            if tpkt_version != 3:
                return ConnectionResult.PROTOCOL_ERROR, f"无效的TPKT版本: {tpkt_version}"
            
            x224_code = response[5] if len(response) > 5 else 0
            if x224_code == 0x0D:
                pass
            elif x224_code == 0x0E:
                return ConnectionResult.AUTH_FAILED, "RDP连接请求被拒绝"
            else:
                return ConnectionResult.PROTOCOL_ERROR, f"未知的X.224响应码: {hex(x224_code)}"
            
            try:
                import subprocess
                result = self._test_rdp_with_external_tool(host, port, username, password)
                if result == ConnectionResult.SUCCESS:
                    return ConnectionResult.SUCCESS, "RDP登录成功 (通过外部工具检测)"
                elif result == ConnectionResult.AUTH_FAILED:
                    return ConnectionResult.AUTH_FAILED, "RDP认证失败 (通过外部工具检测)"
            except ImportError:
                pass
            except Exception:
                pass
            
            return ConnectionResult.NETWORK_ERROR, "RDP服务可连接，但认证检测需要完整的RDP客户端实现 (建议在Windows环境使用pywin32或使用xfreerdp工具)"
            
        except Exception as e:
            raise e
    
    def _build_tpkt_header(self, length: int) -> bytes:
        """构建TPKT头部"""
        return struct.pack('!BBH', 3, 0, length)
    
    def _build_x224_connection_request(self) -> bytes:
        """构建X.224连接请求PDU"""
        x224_header = struct.pack('!BBB', 
            6,
            0xE0,
            0
        )
        
        routing_token = b''
        cookie = b''
        
        protocol_data = (
            b'\x01\x00' +
            struct.pack('<H', 8) +
            struct.pack('<I', 0x00000008)
        )
        
        total_length = len(x224_header) + len(routing_token) + len(cookie) + 1 + len(protocol_data)
        
        x224_header = struct.pack('!BBB', 
            total_length - 1,
            0xE0,
            0
        )
        
        return x224_header + routing_token + cookie + b'\x00' + protocol_data
    
    def _test_rdp_with_external_tool(self, host: str, port: int, username: str, password: str) -> Optional[ConnectionResult]:
        """
        尝试使用外部RDP工具进行认证检测
        注意：这需要系统安装了xfreerdp等工具
        """
        import subprocess
        import shutil
        
        xfreerdp_path = shutil.which('xfreerdp')
        if not xfreerdp_path:
            return None
        
        try:
            cmd = [
                xfreerdp_path,
                '/v:{}:{}'.format(host, port),
                '/u:{}'.format(username),
                '/p:{}'.format(password),
                '/cert:ignore',
                '+auth-only',
                '/log-level:WARN'
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=self.timeout + 5,
                text=True
            )
            
            output = result.stdout + result.stderr
            
            if result.returncode == 0:
                return ConnectionResult.SUCCESS
            elif 'authentication failure' in output.lower() or 'logon failure' in output.lower():
                return ConnectionResult.AUTH_FAILED
            elif 'timeout' in output.lower():
                return ConnectionResult.TIMEOUT
            elif 'connection refused' in output.lower() or 'unreachable' in output.lower():
                return ConnectionResult.NETWORK_ERROR
            else:
                return None
                
        except subprocess.TimeoutExpired:
            return ConnectionResult.TIMEOUT
        except Exception:
            return None


class TargetValidator:
    """目标格式校验器"""
    
    VALID_PROTOCOLS = {'ssh', 'mysql', 'redis', 'ftp', 'rdp'}
    
    @staticmethod
    def validate_host(host: str) -> Tuple[bool, str]:
        """验证主机名或IP地址"""
        if not host or not host.strip():
            return False, "主机名不能为空"
        
        host = host.strip()
        
        import re
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ipv4_pattern, host):
            octets = host.split('.')
            for octet in octets:
                if not 0 <= int(octet) <= 255:
                    return False, f"无效的IP地址: {host}"
            return True, ""
        
        if len(host) > 255:
            return False, f"主机名太长: {host}"
        
        hostname_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$'
        if re.match(hostname_pattern, host):
            return True, ""
        
        if host == 'localhost':
            return True, ""
        
        return False, f"无效的主机格式: {host}"
    
    @staticmethod
    def validate_port(port_str: str) -> Tuple[bool, int, str]:
        """验证端口号"""
        try:
            port = int(port_str)
            if not 1 <= port <= 65535:
                return False, 0, f"端口号必须在1-65535之间: {port_str}"
            return True, port, ""
        except ValueError:
            return False, 0, f"无效的端口号格式: {port_str}"
    
    @staticmethod
    def validate_protocol(protocol: str) -> Tuple[bool, str, str]:
        """验证协议类型
        
        Returns:
            (是否有效, 标准化协议名或空字符串, 错误信息或空字符串)
        """
        protocol_lower = protocol.strip().lower()
        if protocol_lower not in TargetValidator.VALID_PROTOCOLS:
            return False, "", f"不支持的协议: {protocol}，支持的协议: {', '.join(TargetValidator.VALID_PROTOCOLS)}"
        return True, protocol_lower, ""
    
    @staticmethod
    def validate_target_line(line: str, line_number: int) -> Tuple[bool, Optional[Tuple[str, int, str]], str]:
        """
        验证单行目标配置
        
        Returns:
            (是否有效, (主机, 端口, 协议)或None, 错误信息)
        """
        line = line.strip()
        if not line or line.startswith('#'):
            return True, None, ""
        
        parts = line.split()
        if len(parts) < 3:
            return False, None, f"第{line_number}行格式错误，需要至少3个字段 (host port protocol)，实际只有{len(parts)}个"
        
        host = parts[0]
        port_str = parts[1]
        protocol = parts[2]
        
        valid, msg = TargetValidator.validate_host(host)
        if not valid:
            return False, None, f"第{line_number}行: {msg}"
        
        valid, port, msg = TargetValidator.validate_port(port_str)
        if not valid:
            return False, None, f"第{line_number}行: {msg}"
        
        valid, protocol_lower, msg = TargetValidator.validate_protocol(protocol)
        if not valid:
            return False, None, f"第{line_number}行: {msg}"
        
        return True, (host, port, protocol_lower), ""


class WeakPasswordScanner:
    """弱口令扫描器"""
    
    def __init__(
        self,
        targets_file: str,
        protocols: List[str],
        users_file: str,
        passwords_file: str,
        threads: int,
        timeout: int,
        output_dir: str = "./logs",
        debug: bool = False
    ):
        self.targets_file = targets_file
        self.protocols = protocols
        self.users_file = users_file
        self.passwords_file = passwords_file
        self.threads = threads
        self.timeout = timeout
        self.output_dir = output_dir
        self.debug = debug
        
        self.scanner = ProtocolScanner(timeout=timeout)
        self.successful_logins: List[Dict[str, Any]] = []
        self.network_errors: List[Dict[str, Any]] = []
        self.auth_failures: List[Dict[str, Any]] = []
        
        self.lock = threading.Lock()
        self._setup_logging()
        
        self.logger.info("弱口令扫描器初始化完成")
        self.logger.info(f"配置: 目标文件={targets_file}, 协议={protocols}, 线程数={threads}, 超时={timeout}秒")
    
    def _setup_logging(self):
        """设置日志"""
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = os.path.join(self.output_dir, f"scan_result_{timestamp}.log")
        self.result_file = os.path.join(self.output_dir, f"successful_logins_{timestamp}.json")
        self.error_file = os.path.join(self.output_dir, f"errors_{timestamp}.json")
        
        log_level = logging.DEBUG if self.debug else logging.INFO
        
        logger = logging.getLogger()
        logger.setLevel(log_level)
        
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
        
        file_handler = logging.FileHandler(self.log_file, encoding='utf-8')
        file_handler.setLevel(log_level)
        
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)
        
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)
        
        logger.addHandler(file_handler)
        logger.addHandler(console_handler)
        
        self.logger = logging.getLogger(__name__)
        self.scanner.logger = self.logger
    
    def _load_targets(self) -> List[Tuple[str, int, str]]:
        """加载并验证目标列表"""
        targets = []
        errors = []
        
        if not os.path.exists(self.targets_file):
            raise FileNotFoundError(f"目标文件不存在: {self.targets_file}")
        
        self.logger.info(f"正在加载目标文件: {self.targets_file}")
        
        with open(self.targets_file, 'r', encoding='utf-8') as f:
            for line_number, line in enumerate(f, 1):
                valid, target, msg = TargetValidator.validate_target_line(line, line_number)
                
                if not valid:
                    errors.append(msg)
                    self.logger.warning(f"目标格式错误: {msg}")
                    continue
                
                if target:
                    host, port, protocol = target
                    if protocol in self.protocols:
                        targets.append((host, port, protocol))
                        self.logger.debug(f"加载目标: {host}:{port} ({protocol})")
                    else:
                        self.logger.debug(f"跳过目标 {host}:{port}，协议 {protocol} 不在扫描列表中")
        
        if errors:
            self.logger.warning(f"目标文件中发现 {len(errors)} 个格式错误")
        
        if not targets:
            raise ValueError(f"没有加载到有效的目标，请检查目标文件格式和协议配置")
        
        self.logger.info(f"成功加载 {len(targets)} 个有效目标")
        return targets
    
    def _load_users(self) -> List[str]:
        """加载用户名字典"""
        if not os.path.exists(self.users_file):
            raise FileNotFoundError(f"用户名字典文件不存在: {self.users_file}")
        
        users = []
        with open(self.users_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    users.append(line)
        
        if not users:
            raise ValueError(f"用户名字典为空: {self.users_file}")
        
        self.logger.info(f"加载用户名: {len(users)} 个")
        return users
    
    def _load_passwords(self) -> List[str]:
        """加载密码字典"""
        if not os.path.exists(self.passwords_file):
            raise FileNotFoundError(f"密码字典文件不存在: {self.passwords_file}")
        
        passwords = []
        with open(self.passwords_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    passwords.append(line)
        
        if not passwords:
            raise ValueError(f"密码字典为空: {self.passwords_file}")
        
        self.logger.info(f"加载密码: {len(passwords)} 个")
        return passwords
    
    def _record_result(
        self, 
        host: str, 
        port: int, 
        protocol: str, 
        username: str, 
        password: str, 
        result: ConnectionResult, 
        message: str
    ):
        """记录扫描结果"""
        login_info = {
            "host": host,
            "port": port,
            "protocol": protocol,
            "username": username,
            "password": password,
            "timestamp": datetime.now().isoformat(),
            "result": result.value,
            "message": message
        }
        
        with self.lock:
            if result == ConnectionResult.SUCCESS:
                self.successful_logins.append(login_info)
                self.logger.info(f"[成功] {protocol}://{host}:{port} - {username}:{password}")
            elif result == ConnectionResult.NETWORK_ERROR:
                self.network_errors.append(login_info)
                self.logger.warning(f"[网络错误] {protocol}://{host}:{port} - {message}")
            elif result == ConnectionResult.TIMEOUT:
                self.network_errors.append(login_info)
                self.logger.warning(f"[超时] {protocol}://{host}:{port} - {message}")
            elif result == ConnectionResult.AUTH_FAILED:
                self.auth_failures.append(login_info)
                if self.debug:
                    self.logger.debug(f"[认证失败] {protocol}://{host}:{port} - {username}:{password}")
            else:
                if self.debug:
                    self.logger.debug(f"[{result.value}] {protocol}://{host}:{port} - {message}")
    
    def _test_login(
        self, 
        host: str, 
        port: int, 
        protocol: str, 
        username: str, 
        password: str
    ) -> Tuple[ConnectionResult, str, str, int, str, str, str]:
        """测试单个登录
        
        Returns:
            (结果类型, 详细信息, 主机, 端口, 协议, 用户名, 密码)
        """
        try:
            if protocol == 'ssh':
                result, message = self.scanner.test_ssh(host, port, username, password)
            elif protocol == 'mysql':
                result, message = self.scanner.test_mysql(host, port, username, password)
            elif protocol == 'redis':
                result, message = self.scanner.test_redis(host, port, username, password)
            elif protocol == 'ftp':
                result, message = self.scanner.test_ftp(host, port, username, password)
            elif protocol == 'rdp':
                result, message = self.scanner.test_rdp(host, port, username, password)
            else:
                result = ConnectionResult.PROTOCOL_ERROR
                message = f"不支持的协议: {protocol}"
            
            return result, message, host, port, protocol, username, password
            
        except Exception as e:
            return ConnectionResult.PROTOCOL_ERROR, str(e), host, port, protocol, username, password
    
    def _write_results(self):
        """统一写入扫描结果"""
        self.logger.info("正在保存扫描结果...")
        
        if self.successful_logins:
            with open(self.result_file, 'w', encoding='utf-8') as f:
                json.dump({
                    "scan_info": {
                        "timestamp": datetime.now().isoformat(),
                        "total_successful": len(self.successful_logins),
                        "total_network_errors": len(self.network_errors),
                        "total_auth_failures": len(self.auth_failures)
                    },
                    "successful_logins": self.successful_logins
                }, f, ensure_ascii=False, indent=2)
            self.logger.info(f"成功登录结果已保存到: {self.result_file}")
        
        if self.network_errors:
            with open(self.error_file, 'w', encoding='utf-8') as f:
                json.dump({
                    "network_errors": self.network_errors
                }, f, ensure_ascii=False, indent=2)
            self.logger.info(f"网络错误日志已保存到: {self.error_file}")
    
    def scan(self) -> Dict[str, Any]:
        """开始扫描
        
        Returns:
            包含扫描统计和结果的字典
        """
        self.logger.info("=" * 60)
        self.logger.info("开始弱口令扫描")
        self.logger.info("=" * 60)
        
        try:
            targets = self._load_targets()
            users = self._load_users()
            passwords = self._load_passwords()
        except Exception as e:
            self.logger.error(f"加载配置失败: {e}")
            raise
        
        tasks = []
        for host, port, protocol in targets:
            if protocol == 'redis':
                for password in passwords:
                    tasks.append((host, port, protocol, "", password))
            else:
                for username in users:
                    for password in passwords:
                        tasks.append((host, port, protocol, username, password))
        
        total_tasks = len(tasks)
        self.logger.info(f"总共需要尝试: {total_tasks} 次登录")
        self.logger.info(f"使用 {self.threads} 个并发线程")
        self.logger.info("-" * 60)
        
        completed = 0
        successful_count = 0
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_task = {
                executor.submit(self._test_login, *task): task 
                for task in tasks
            }
            
            for future in as_completed(future_to_task):
                try:
                    result, message, host, port, protocol, username, password = future.result()
                    self._record_result(host, port, protocol, username, password, result, message)
                    
                    completed += 1
                    if result == ConnectionResult.SUCCESS:
                        successful_count += 1
                    
                    if completed % 100 == 0 or completed == total_tasks:
                        self.logger.info(f"进度: {completed}/{total_tasks} ({(completed/total_tasks*100):.1f}%) - 已发现 {successful_count} 个弱口令")
                        
                except Exception as e:
                    task = future_to_task[future]
                    self.logger.error(f"任务执行错误 {task}: {e}")
                    completed += 1
        
        self.logger.info("-" * 60)
        self.logger.info("扫描完成!")
        self.logger.info(f"  成功登录: {len(self.successful_logins)} 个")
        self.logger.info(f"  网络错误: {len(self.network_errors)} 个")
        self.logger.info(f"  认证失败: {len(self.auth_failures)} 个")
        self.logger.info("=" * 60)
        
        self._write_results()
        
        return {
            "successful": self.successful_logins,
            "network_errors": self.network_errors,
            "auth_failures": self.auth_failures,
            "statistics": {
                "total_attempts": total_tasks,
                "successful_count": len(self.successful_logins),
                "network_error_count": len(self.network_errors),
                "auth_failure_count": len(self.auth_failures)
            }
        }


def main():
    parser = argparse.ArgumentParser(description='弱口令扫描工具 - 支持SSH、MySQL、Redis、FTP、RDP等协议')
    
    parser.add_argument('--targets', required=True, help='目标列表文件路径，格式：host port protocol')
    parser.add_argument('--protocols', required=True, help='协议列表，用逗号分隔，如：ssh,mysql,redis,ftp,rdp')
    parser.add_argument('--users', required=True, help='用户名字典文件路径')
    parser.add_argument('--passwords', required=True, help='密码字典文件路径')
    parser.add_argument('--threads', type=int, default=10, help='并发线程数，默认10')
    parser.add_argument('--timeout', type=int, default=5, help='连接超时时间（秒），默认5')
    parser.add_argument('--output', default='./logs', help='输出目录，默认./logs')
    parser.add_argument('--debug', action='store_true', help='启用调试模式，显示详细日志')
    parser.add_argument('--compare', type=str, default=None, help='与预期结果文件对比验证')
    
    args = parser.parse_args()
    
    protocols = [p.strip().lower() for p in args.protocols.split(',')]
    
    for protocol in protocols:
        if protocol not in TargetValidator.VALID_PROTOCOLS:
            print(f"错误: 不支持的协议 '{protocol}'")
            print(f"支持的协议: {', '.join(TargetValidator.VALID_PROTOCOLS)}")
            sys.exit(1)
    
    scanner = WeakPasswordScanner(
        targets_file=args.targets,
        protocols=protocols,
        users_file=args.users,
        passwords_file=args.passwords,
        threads=args.threads,
        timeout=args.timeout,
        output_dir=args.output,
        debug=args.debug
    )
    
    try:
        results = scanner.scan()
        
        if args.compare:
            from comparison import compare_results
            compare_results(results["successful"], args.compare, scanner.logger)
        
        sys.exit(0)
        
    except KeyboardInterrupt:
        scanner.logger.info("扫描被用户中断")
        scanner._write_results()
        sys.exit(1)
    except Exception as e:
        scanner.logger.error(f"扫描失败: {e}")
        if scanner.debug:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()

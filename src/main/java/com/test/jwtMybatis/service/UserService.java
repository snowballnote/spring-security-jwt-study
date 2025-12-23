package com.test.jwtMybatis.service;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import com.test.jwtMybatis.dto.UserAddForm;
import com.test.jwtMybatis.entity.User;
import com.test.jwtMybatis.repository.UserRepository;

@Service
public class UserService {
	
	// DB 접근을 담당하는 Repository
	private final UserRepository userRepository;
	
	// 비밀번호 암호화를 담당하는 Encoder (SecurityConfig에서 Bean 등록됨)
	private final BCryptPasswordEncoder bCryptPasswordEncoder;
	
	// 생성자 주입
	// - Spring이 UserRepository, BCryptPasswordEncoder를 자동으로 주입
	public UserService(UserRepository userRepository, 
			BCryptPasswordEncoder bCryptPasswordEncoder) {
		this.userRepository = userRepository;
		this.bCryptPasswordEncoder = bCryptPasswordEncoder;
	}
	
	// 회원가입 처리 로직
	public void joinProcess(UserAddForm userAddForm) {
		// 1. 클라이언트가 입력한 값 추출
		String username = userAddForm.getUsername();
		String password = userAddForm.getPassword();
		
		// 2. 아이디 중복 여부 확인
		// existsByUsername -> SELECT COUNT(*) > 0 형태의 쿼리 실행
		Boolean isExist = userRepository.existsByUsername(username);
		
		// 3. 이미 존재하면 회원가입 중단
		if(isExist) {
			System.out.println("이름 중복");
			return; // 여기서 끝(DB 저장 안 됨)
		}
		
		// 4. User 엔티티 생성
		User data = new User();
		
		// 5. 아이디 설정
		data.setUsername(username);
		
		// 6. 비밀번호 암호화
		// - 평문 비밀번호를 BCrypt로 해시 처리
		// - 같은 비밀번호라도 매번 다른 값이 저장됨
		data.setPassword(bCryptPasswordEncoder.encode(password));
		
		// 7. 권한 설정
		// hasRole("ADMIN")을 쓰려면 반드시 "ROLE_ADMIN" 형태여야 함
		data.setRole("ROLE_ADMIN");
		
		// 8. DB 저장
		userRepository.save(data);
	}
}
/*
[POST /addUser 요청]
        ↓
Controller
        ↓
UserService.joinProcess()
        ↓
1️ username, password 추출
        ↓
2️ existsByUsername(username)
        ↓
3️ 중복이면 return (끝)
        ↓
4️ User 엔티티 생성
        ↓
5️ 비밀번호 BCrypt 암호화
        ↓
6️ ROLE_ADMIN 설정
        ↓
7️ userRepository.save()
        ↓
[회원가입 완료]
*/

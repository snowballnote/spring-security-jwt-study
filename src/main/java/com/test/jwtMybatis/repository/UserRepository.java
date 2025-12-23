package com.test.jwtMybatis.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import com.test.jwtMybatis.entity.User;

// 사용자(User) 정보를 DB에서 꺼내고 저장하는 창구
//- Spring Data JPA가 자동으로 구현을 만들어 줌
public interface UserRepository extends JpaRepository<User, Integer> {

	 // 아이디(username)가 이미 있는지 확인하는 메서드
	 // - DB에 같은 username이 있으면 true
	 // - 없으면 false
	 // - 회원가입할 때 "아이디 중복 검사"용
	 Boolean existsByUsername(String username);
	
	 // username으로 사용자 한 명을 찾아오는 메서드
	 // - 로그인할 때 사용
	 // - JWT 로그인 필터 → AuthenticationManager → UserDetailsService 과정에서 호출됨
	 User findByUsername(String username);
}
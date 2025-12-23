package com.test.jwtMybatis.service;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import com.test.jwtMybatis.dto.CustomUserDetails;
import com.test.jwtMybatis.entity.User;
import com.test.jwtMybatis.repository.UserRepository;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    // DB에서 사용자 정보를 꺼내오는 창구
    private final UserRepository userRepository;

    // 생성자 주입
    // Spring이 UserRepository를 자동으로 넣어줌
    public CustomUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    // 1️. 로그인할 때 Spring Security가 자동으로 부르는 메서드
    @Override
    public UserDetails loadUserByUsername(String username)
            throws UsernameNotFoundException {

        // DB에서 아이디(username)로 사용자 찾기
        User user = userRepository.findByUsername(username);

        // 사용자가 DB에 있으면
        if (user != null) {

            // DB에서 가져온 User를
            // Spring Security가 이해할 수 있는 신분증(UserDetails)으로 바꿔서 반환
            // → 이 값을 AuthenticationManager가 받아서
            // → 비밀번호가 맞는지, 권한이 있는지 검사함
            return new CustomUserDetails(user);
        }

        // 사용자가 없으면
        // → "그런 아이디 없음" 이라는 뜻
        // → Spring Security는 이 경우 로그인 실패로 처리함
        return null;
    }
}

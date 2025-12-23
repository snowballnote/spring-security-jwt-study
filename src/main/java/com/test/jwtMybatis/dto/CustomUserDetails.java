package com.test.jwtMybatis.dto;

import java.util.ArrayList;
import java.util.Collection;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import com.test.jwtMybatis.entity.User;

// Spring Security가 이해할 수 있는 "사용자 정보 카드"
// - 우리 User 엔티티를
// - Spring Security가 쓰는 UserDetails 형태로 바꿔주는 역할
public class CustomUserDetails implements UserDetails {
	// 실제 DB에서 가져온 사용자 정보
	private final User user;
	
	// 생성자
	// - UserDetailsService에서 user를 조회한 뒤 여기로 전달함
	public CustomUserDetails(User user) {
        this.user = user;
    }
	
	// 1. 사용자 권한 정보 반환
	@Override
	 public Collection<? extends GrantedAuthority> getAuthorities() {

        // 권한을 담을 바구니
        Collection<GrantedAuthority> collection = new ArrayList<>();

        // 사용자의 권한(ROLE_ADMIN, ROLE_USER 등)을 하나 추가
        collection.add(new GrantedAuthority() {
            @Override
            public String getAuthority() {
                // DB에 저장된 권한 문자열 그대로 반환
                // 예: "ROLE_ADMIN"
                return user.getRole();
            }
        });
        
        // 권한 목록 반환
        return collection;
    }

    // 2️. 비밀번호 반환
    @Override
    public String getPassword() {
        // DB에 저장된 암호화된 비밀번호
        return user.getPassword();
    }

    // 3️. 사용자 아이디 반환
    @Override
    public String getUsername() {
        // 로그인에 사용하는 아이디
        return user.getUsername();
    }
    
    // 4️. 계정 상태 체크 메서드들
    // Spring Security는 인증 과정에서 아래 메서드들을 모두 검사함
    // 하나라도 false면 로그인 실패 처리됨
    @Override
    public boolean isAccountNonExpired() {
        // 계정이 만료되지 않았는지
        // true  → 아직 사용 가능
        // false → 계정 만료 (로그인 불가)
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        // 계정이 잠겨있지 않은지
        // false면 "계정 잠김"으로 로그인 차단
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        // 비밀번호가 만료되지 않았는지
        return true;
    }

    @Override
    public boolean isEnabled() {
        // 계정 활성화 여부
        // false면 탈퇴/비활성 계정
        return true;
    }
}
/*
JWTLoginFilter
   ↓
AuthenticationManager
   ↓
AuthenticationProvider
   ↓
UserDetailsService
   ↓
UserRepository.findByUsername()
   ↓
CustomUserDetails 생성
   ↓
비밀번호 / 권한 / 계정상태 검사
*/